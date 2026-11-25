# The egress proxy for utility-suite servers that need the internet (BEN-002;
# ruling on #259). squid 6.13 from Canonical's image, pinned by digest. The
# runner mounts the attempt's generated squid.conf at /etc/squid/squid.conf
# and the attempt's egress/ directory at /var/log/squid, and starts it with
# --cap-drop ALL, no new privileges and the box's own user, on the default
# bridge and the attempt's --internal network (as `proxy`).
FROM ubuntu/squid@sha256:3de2e64f0ca6efdac3e98557607dc0f23050037f3885016d5d5bfcf9950501b8
ENTRYPOINT ["squid", "-N", "-f", "/etc/squid/squid.conf"]
