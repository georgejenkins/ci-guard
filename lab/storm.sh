for j in $(seq $(nproc)); do (for i in $(seq 5000); do /usr/bin/true; done) & done; wait; echo "$(( $(nproc) * 5000 )) started"
