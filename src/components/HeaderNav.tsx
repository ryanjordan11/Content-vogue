import { useEffect, useState } from 'react';
import { Bell, CheckCheck } from 'lucide-react';
import { apiFetch, type NotificationItem, type SessionUser } from '../lib/api';

export type AppView = 'overview' | 'vault' | 'atelier' | 'governance' | 'security';

interface HeaderNavProps {
  activeView: AppView;
  onNavigate: (view: AppView) => void;
  user: SessionUser | null;
  token: string | null;
  onOpenAuth: () => void;
  onLogout: () => void;
}

export function HeaderNav({
  activeView,
  onNavigate,
  user,
  token,
  onOpenAuth,
  onLogout,
}: HeaderNavProps) {
  const [notifOpen, setNotifOpen] = useState(false);
  const [unreadCount, setUnreadCount] = useState(0);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  useEffect(() => {
    if (!user || !token) {
      setUnreadCount(0);
      setNotifications([]);
      setNotifOpen(false);
      return;
    }

    const controller = new AbortController();

    async function connectStream() {
      try {
        const res = await fetch('/api/notifications/stream', {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        });
        if (!res.ok || !res.body) return;
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';
          for (const frame of frames) {
            const line = frame.trim();
            if (line.startsWith('data: ')) {
              try {
                const payload = JSON.parse(line.slice(6)) as { unreadCount?: number };
                setUnreadCount(payload.unreadCount ?? 0);
              } catch {
                // ignore malformed frame
              }
            }
          }
        }
      } catch {
        // stream closed or aborted
      }
    }

    connectStream();
    return () => controller.abort();
  }, [user, token]);

  async function toggleNotifications() {
    const next = !notifOpen;
    setNotifOpen(next);
    if (next && token) {
      try {
        const data = await apiFetch<{ notifications: NotificationItem[] }>(
          '/api/notifications',
          {},
          token
        );
        setNotifications(data.notifications ?? []);
      } catch {
        // ignore transient error
      }
    }
  }

  async function markAllRead() {
    if (!token) return;
    await apiFetch('/api/notifications', { method: 'PATCH', body: JSON.stringify({}) }, token);
    setUnreadCount(0);
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  }

  const navItems: Array<{ id: AppView; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'vault', label: 'Private Vault' },
    { id: 'atelier', label: 'Atelier' },
    { id: 'governance', label: 'Governance' },
    { id: 'security', label: 'Security' },
  ];

  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-[#0B0B0D]/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1200px] items-center justify-between gap-8 px-6 py-4">
        <button
          type="button"
          onClick={() => onNavigate('overview')}
          className="font-serif text-xl font-semibold tracking-[0.14em] text-[#F4F1EA] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#C8A45D]"
        >
          VOGUEVAULT
        </button>

        <nav className="hidden items-center gap-7 md:flex" aria-label="Primary navigation">
          {navItems.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`border-b pb-1 text-sm transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#C8A45D] ${
                  isActive
                    ? 'border-[#C8A45D] text-[#F4F1EA]'
                    : 'border-transparent text-[#A8A49B] hover:text-[#F4F1EA]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          {user && (
            <div className="relative">
              <button
                type="button"
                onClick={toggleNotifications}
                aria-label="Open notifications"
                className="relative flex h-10 w-10 items-center justify-center rounded-md border border-white/12 text-[#F4F1EA] transition-colors duration-150 hover:border-[#C8A45D] focus-visible:outline-2 focus-visible:outline-[#C8A45D]"
              >
                <Bell className="h-4 w-4" strokeWidth={1.6} />
                {unreadCount > 0 && (
                  <span className="tabular-nums absolute -right-1.5 -top-1.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-[#C8A45D] px-1 text-[10px] font-semibold text-[#0B0B0D]">
                    {unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 z-50 mt-2 w-80 rounded-lg border border-white/12 bg-[#141418] p-4 shadow-2xl">
                  <div className="mb-3 flex items-center justify-between border-b border-white/10 pb-2">
                    <span className="font-serif text-lg text-[#F4F1EA]">Vault Alerts</span>
                    <button
                      type="button"
                      onClick={markAllRead}
                      className="flex items-center gap-1 text-xs text-[#A8A49B] hover:text-[#F4F1EA]"
                    >
                      <CheckCheck className="h-3.5 w-3.5" /> Mark read
                    </button>
                  </div>
                  <div className="max-h-72 space-y-2 overflow-y-auto">
                    {notifications.length === 0 ? (
                      <p className="py-4 text-center text-xs text-[#A8A49B]">
                        No notifications in your ledger.
                      </p>
                    ) : (
                      notifications.map((n) => (
                        <div
                          key={n.id}
                          className={`rounded border p-3 text-xs ${
                            n.read
                              ? 'border-white/8 bg-[#0B0B0D]/50'
                              : 'border-[#C8A45D]/40 bg-[#C8A45D]/8'
                          }`}
                        >
                          <p className="font-medium text-[#F4F1EA]">{n.title}</p>
                          <p className="mt-1 leading-relaxed text-[#A8A49B]">{n.message}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {user ? (
            <button
              type="button"
              onClick={onLogout}
              className="rounded-md border border-white/15 px-4 py-2 text-xs font-medium text-[#F4F1EA] transition-colors duration-150 hover:border-[#C8A45D] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#C8A45D]"
            >
              Sign Out
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="rounded-md bg-[#C8A45D] px-5 py-2 text-xs font-semibold text-[#0B0B0D] transition-colors duration-150 hover:bg-[#DEC07C] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-[#F4F1EA]"
            >
              Sign In
            </button>
          )}
        </div>
      </div>

      {/* Compact single-line mobile nav strip (under 15% mobile height cap) */}
      <nav
        className="flex items-center gap-5 overflow-x-auto border-t border-white/8 px-6 py-2 md:hidden"
        aria-label="Mobile navigation"
      >
        {navItems.map((item) => {
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              className={`text-xs whitespace-nowrap shrink-0 ${
                isActive ? 'font-medium text-[#C8A45D]' : 'text-[#A8A49B]'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>
    </header>
  );
}
