# Snippet for https://tincapp.euxane.eu/doc.html — Network interface

Add under the list of configuration keys:

**StrictSplitTunneling = [auto|on|off]**

Controls the userspace filter that blocks applications from injecting traffic
into the TUN interface via `SO_BINDTODEVICE` when they are not allowed by
per-app routing.

- `auto` (default): enable the filter only when `AllowApplication` or
  `DisallowApplication` is set.
- `on`: always enable the filter. Connection owners that cannot be resolved
  (including apps that only bind to the TUN) are dropped.
- `off`: never enable the filter, even when per-app application lists are present.

When the filter is off (or not applicable), behaviour is identical to stock tincapp.
