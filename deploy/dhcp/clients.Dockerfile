# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: OPS-008, OPS-905 (T51.3 stage 4, AC2, AC3) — real DHCPv4 client and foreign-server test
# image for deploy/dhcp/e2e.sh on an isolated Docker bridge (192.0.2.0/24).
#
# Test-client and foreign-server choices (recorded for the T51.3 Done note):
# - BusyBox udhcpc: built into Alpine BusyBox (runtime test binary only; no code copied).
# - dhcpcd: BSD-2-Clause licensed second independent DHCPv4 client implementation.
# - kea-dhcp4: MPL-2.0 licensed ISC Kea DHCPv4 server used as the foreign server in AC3.
# - kea-dhcp6: the same for DHCPv6 in deploy/dhcp/e2e6.sh (OPS-908, T52.5).
FROM alpine:3.20

RUN apk add --no-cache \
      dhcpcd \
      kea-dhcp4 \
      kea-dhcp6 \
      iproute2 \
      curl \
      jq \
      tcpdump \
      python3 \
      bind-tools \
 && mkdir -p /run/kea /var/lib/kea /var/lib/dhcpcd /run/dhcpcd
