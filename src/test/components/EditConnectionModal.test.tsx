import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}));

vi.mock('@/components/ui/dialog', () => ({
  Dialog: ({ open, children }: { open: boolean; children: React.ReactNode }) => open ? <div>{children}</div> : null,
  DialogContent: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogDescription: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogFooter: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogHeader: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  DialogTitle: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

vi.mock('@/components/ui/button', () => ({
  Button: ({ children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) => <button {...props}>{children}</button>,
}));

vi.mock('@/components/ui/input', () => ({
  Input: (props: React.InputHTMLAttributes<HTMLInputElement>) => <input {...props} />,
}));

vi.mock('@/components/ui/label', () => ({
  Label: ({ children, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) => <label {...props}>{children}</label>,
}));

vi.mock('@/components/ui/radio-group', () => ({
  RadioGroup: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  RadioGroupItem: (props: React.InputHTMLAttributes<HTMLInputElement>) => <input type="radio" {...props} />,
}));

vi.mock('@/components/ui/select', () => ({
  Select: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectContent: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectItem: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectTrigger: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
  SelectValue: () => null,
}));

const appStoreMocks = vi.hoisted(() => ({
  createTab: vi.fn(),
}));

vi.mock('@/store/appStore', () => ({
  useAppStore: () => ({
    groups: [],
    loadGroups: vi.fn(),
    createTab: appStoreMocks.createTab,
  }),
}));

const sessionTreeMocks = vi.hoisted(() => ({
  connectNodeWithAncestors: vi.fn(),
  expandManualPreset: vi.fn(),
  createTerminalForNode: vi.fn(),
}));

vi.mock('@/store/sessionTreeStore', () => {
  const useSessionTreeStore = () => ({
    connectNodeWithAncestors: sessionTreeMocks.connectNodeWithAncestors,
    createTerminalForNode: sessionTreeMocks.createTerminalForNode,
  });
  useSessionTreeStore.getState = () => ({
    expandManualPreset: sessionTreeMocks.expandManualPreset,
  });
  return { useSessionTreeStore };
});

vi.mock('@/lib/api', () => ({
  api: {
    getSavedConnectionForConnect: vi.fn(),
    markConnectionUsed: vi.fn(),
  },
}));

import { EditConnectionModal } from '@/components/modals/EditConnectionModal';
import { api } from '@/lib/api';

describe('EditConnectionModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sessionTreeMocks.expandManualPreset.mockResolvedValue({ targetNodeId: 'node-1' });
    sessionTreeMocks.createTerminalForNode.mockResolvedValue('term-1');
  });

  it('allows submitting password auth with an explicitly empty password', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);

    render(
      <EditConnectionModal
        open={true}
        onOpenChange={vi.fn()}
        action="connect"
        connection={{
          id: 'conn-1',
          name: 'Empty Password Host',
          host: 'example.com',
          port: 22,
          username: 'tester',
          auth_type: 'password',
        } as never}
        onSubmit={onSubmit}
      />,
    );

    const button = screen.getByRole('button', { name: 'modals.edit_connection.connect' });
    expect(button).not.toBeDisabled();

    fireEvent.click(button);

    await waitFor(() => {
      expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({
        authType: 'password',
        password: '',
      }));
    });
  });

  it('preserves saved upstream proxy when connecting after a password prompt', async () => {
    const upstreamProxy = {
      protocol: 'socks5' as const,
      host: '192.168.28.2',
      port: 1081,
      auth: { type: 'none' as const },
      remoteDns: true,
      noProxy: '',
    };
    vi.mocked(api.getSavedConnectionForConnect).mockResolvedValue({
      name: 'Proxy Host',
      host: '192.168.6.228',
      port: 22,
      username: 'tester',
      auth_type: 'password',
      agent_forwarding: false,
      proxy_chain: [],
      upstream_proxy: upstreamProxy,
    });

    render(
      <EditConnectionModal
        open={true}
        onOpenChange={vi.fn()}
        action="connect"
        connection={{
          id: 'conn-1',
          name: 'Proxy Host',
          host: '192.168.6.228',
          port: 22,
          username: 'tester',
          auth_type: 'password',
        } as never}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText('modals.edit_connection.password_placeholder'), {
      target: { value: 'ssh-secret' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'modals.edit_connection.connect' }));

    await waitFor(() => {
      expect(sessionTreeMocks.expandManualPreset).toHaveBeenCalledWith(expect.objectContaining({
        savedConnectionId: 'conn-1',
        upstreamProxy,
      }));
      expect(sessionTreeMocks.connectNodeWithAncestors).toHaveBeenCalledWith('node-1', {
        rootUpstreamProxy: upstreamProxy,
      });
      expect(sessionTreeMocks.createTerminalForNode).toHaveBeenCalledWith('node-1');
      expect(appStoreMocks.createTab).toHaveBeenCalledWith('terminal', 'term-1');
    });
  });
});
