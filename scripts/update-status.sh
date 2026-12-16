#!/usr/bin/env bash
# Sourced only by root-operated update and rollback tools.
publish_update_status(){
 local state="$1" target="$2" dir=/var/lib/novastaff-update-status tmp
 [[ "$state" =~ ^(passed|failed|rollback)$ && "$target" =~ ^[0-9a-f]{40}$ ]] || return 1
 [[ ! -L "$dir" ]] || return 1
 install -d -o root -g novastaff -m 0750 "$dir" || return 1
 tmp="$(mktemp "$dir/.status.XXXXXXXX")" || return 1
 if printf '%s\n%s\n%s\n' "$state" "$target" "$(date -u +%s)" > "$tmp" &&
 chown root:novastaff "$tmp" && chmod 0640 "$tmp" && mv -T "$tmp" "$dir/latest"; then return 0; fi
 rm -f -- "$tmp"
 return 1
}
