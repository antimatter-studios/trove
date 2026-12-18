import React from 'react';
import * as api from './api.js';

// The one live TOTP code for an entry, shared by the detail pane and the
// Two-Factor Authentication list so both refresh and count down identically.
export function useTotp(databaseId, entryId) {
  const [current, setCurrent] = React.useState(null);
  const [message, setMessage] = React.useState("Loading…");

  React.useEffect(() => {
    let active = true;
    let timer;

    async function refresh() {
      try {
        const result = await api.getTotp(databaseId, entryId);
        if (!active) return;
        if (!result) {
          setCurrent(null);
          setMessage("Code unavailable");
          return;
        }
        const { code, period, validForSecs } = result;
        const periodMs = period * 1000;
        // The backend reports whole seconds, and TOTP windows align to the Unix epoch.
        // Snap to the boundary so an IPC reply crossing it cannot extend an old code.
        const now = Date.now();
        let expiresAt = Math.floor((now + validForSecs * 1000) / periodMs) * periodMs;
        // A reply from just after a boundary (or a truncated remaining time) can snap
        // into the past; move to the next window instead of re-fetching in a tight loop.
        if (expiresAt <= now) expiresAt += periodMs;
        function tick() {
          const remaining = expiresAt - Date.now();
          if (remaining <= 0) {
            setCurrent(null);
            timer = setTimeout(refresh, 0);
            return;
          }
          setCurrent({ code, period, expiresAt, secondsLeft: Math.ceil(remaining / 1000) });
          setMessage("");
          timer = setTimeout(tick, remaining % 1000 || 1000);
        }
        tick();
      } catch {
        if (active) {
          setCurrent(null);
          setMessage("Code unavailable");
        }
      }
    }

    refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [databaseId, entryId]);

  return { current, message };
}

export function formatTotpCode(code) {
  const midpoint = Math.floor(code.length / 2);
  return /^\d{6,}$/.test(code) ? code.slice(0, midpoint) + " " + code.slice(midpoint) : code;
}
