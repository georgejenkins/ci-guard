docker run --rm alpine:3 sh -c 'cp /bin/busybox /tmp/echo; /tmp/echo in tmp; mkdir -p /opt/x; cp /bin/busybox /opt/x/echo; /opt/x/echo in opt; /bin/echo in bin'
mkdir -p share; cp /bin/busybox share/echo 2>/dev/null || docker run --rm -v $PWD/share:/s alpine:3 cp /bin/busybox /s/echo
docker run --rm -v $PWD/share:/tmp alpine:3 /tmp/echo from a mount
