# Sourced by the scripts that run on the lab VM: this machine's internal
# address and client1's, looked up instead of written down, since every new
# VM gets the next free address. (During the book's runs they were
# 10.128.0.10 and 10.128.0.11.)
ME=$(hostname -I | awk '{print $1}')
CLIENT=$(getent hosts client1 | awk '{print $1}')
[ -n "$CLIENT" ] || { echo "client1 not found: run code/lab/client-vm.sh" >&2; exit 1; }
