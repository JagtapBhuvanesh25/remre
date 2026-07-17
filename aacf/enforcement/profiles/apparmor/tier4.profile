# AppArmor profile for AACF Tier 4 sandbox (deny-all — full block)
# Generated for AACF research project

#include <tunables/global>

profile aacf-tier4 flags=(attach_disconnected, mediate_deleted) {
  #include <abstractions/base>

  # Deny all filesystem access except essential process paths
  deny /** rwx,
  /proc/self/maps r,
  /proc/self/status r,

  # Deny all network
  deny network,

  # Deny all capabilities
  deny capability,

  # Deny executing anything
  deny /** x,

  # Deny signals except to self
  signal (receive),

  # Deny mount/umount
  deny mount,
  deny umount,

  # Deny ptrace
  deny ptrace,
}
