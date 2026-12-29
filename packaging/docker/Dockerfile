# callgate's container image (OPS-004, #692): the four static binaries of the
# platform's archive, the license files and the CA roots, on nothing. The
# context is the directory scripts/image-build.sh stages; COPY only, so what
# is in the image is what is in it.
FROM scratch
COPY root/ /
# The user's home, and the state directory, a volume's place: callgate refuses
# a journal's directory that others can read (#299). Each is copied as a child
# of a directory that is there, which keeps its staged mode of 700. docker 28
# gives the target of a COPY 755 instead, whatever --chmod says.
COPY --chown=65532:65532 private/home/ /home/
COPY --chown=65532:65532 private/lib/ /var/lib/
# The config, the lock, the journal and the `file` secrets are all in
# /var/lib/callgate, by callgate's own discovery order and defaults.
ENV HOME=/home/nonroot XDG_CONFIG_HOME=/var/lib XDG_DATA_HOME=/var/lib
# Not the state directory: from there every plain string in a call's arguments
# reads as a path in it, and is refused (#696).
WORKDIR /home/nonroot
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/callgate"]
CMD ["serve", "--stdio"]
