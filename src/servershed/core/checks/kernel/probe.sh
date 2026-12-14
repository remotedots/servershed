# probe: kernel (installed kernels, reboot flag, GRUB default).
# Runs in its own subshell after probe_head.sh (kv, has); "$@" = the asset's docroots.

# kernels installed vs running
for k in /boot/vmlinuz-*; do [ -e "$k" ] && kv kernel_installed "${k#/boot/vmlinuz-}"; done
[ -e /var/run/reboot-required ] && kv reboot_required 1

if [ -r /etc/default/grub ]; then
  kv grub_default "$(sed -n 's/^GRUB_DEFAULT=//p' /etc/default/grub | tr -d '"' | tail -n1)"
fi
