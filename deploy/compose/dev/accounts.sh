#!/bin/sh
# Accounts of the dev profile. The passwords are random, made on this machine
# and only worth something on it.
set -eu
umask 077
list=/state/passwords.txt
if [ ! -s "$list" ]; then
    for role in editor approver viewer; do
        password=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
        echo "$password" | arkgate account /config/admin.kdl set "$role" --role "$role" > /dev/null
        echo "$role $password" >> "$list.new"
    done
    mv "$list.new" "$list"
fi
echo "Accounts of the web UI, name and password:"
cat "$list"
