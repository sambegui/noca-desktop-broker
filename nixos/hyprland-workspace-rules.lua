-- Hyprland (Lua dialect) co-pilot rules for the disposable NOCA desktop VM.
-- Install: copy to the nixos repo as hypr/noca.lua and add require("hypr.noca")
-- to hypr/hyprland.lua.
--
-- Workspace 9 is the "Agent Desktop" tab: watch the agent there, take the mouse
-- for a login or 2FA prompt, then flip back. The red border marks the agent VM
-- so it is never mistaken for a host window.
--
-- The match patterns are not yet confirmed against a live window: check
-- `hyprctl clients` on first launch.

for _, match in ipairs({
  -- noVNC app window: --app=http://127.0.0.1:16080/vnc.html
  { class = "chrome-127\\.0\\.0\\.1__.*vnc.*" },
  { title = ".*noVNC.*" },
  -- virt-viewer: VM console only, not the agent's :1 desktop
  { class = ".*virt-viewer.*" },
}) do
  hl.window_rule({
    match = match,
    workspace = "9 silent",
    tile = true,
    border_color = "rgb(ff2a5f) rgb(881133)",
  })
end
