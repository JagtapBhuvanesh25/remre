# AppArmor profile for AACF Tier 0 sandbox (full access — development/low-risk)
# Generated for AACF research project

#include <tunables/global>

profile aacf-tier0 flags=(attach_disconnected, mediate_deleted) {
  #include <abstractions/base>
  #include <abstractions/python>
  #include <abstractions/nameservice>

  # Full filesystem read/write
  /** rw,

  # Allow network
  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,

  # Allow executing other programs
  /** ix,

  # Allow all capabilities
  capability,

  # Signal handling
  signal (send, receive),

  # Mount/unmount (limited)
  deny mount,
  deny umount,

  # Deny ptrace (prevent container escape via ptrace)
  deny ptrace,
}
