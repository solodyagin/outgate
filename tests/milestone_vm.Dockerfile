FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends linux-image-cloud-amd64 initramfs-tools qemu-system-x86 qemu-utils e2fsprogs iproute2 iputils-ping openssh-server openssh-client python3 ca-certificates && rm -rf /var/lib/apt/lists/*
