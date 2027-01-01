#!/bin/sh
# Accounts of the dev profile. The passwords are random, made on this machine
# and only worth something on it.
set -eu
umask 077
list=/state/passwords.txt
touch "$list"
# One account for each role. A role that the list does not have yet gets its
# account now, so a volume of an older start gains the new ones and keeps
# the passwords that it has. The line is written after the account exists.
#
# The account admin holds every role, so that one sign-in opens every page
# and can change the policy. It still cannot approve its own change: that
# takes the account approver. In production give admin only to the people
# who manage accounts.
for role in editor approver viewer admin; do
    if ! grep -q "^$role " "$list"; then
        password=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
        roles="--role $role"
        if [ "$role" = admin ]; then roles="--role admin --role editor --role approver"; fi
        # shellcheck disable=SC2086 # the roles are several words on purpose
        echo "$password" | arkgate account /config/admin.kdl set "$role" $roles > /dev/null
        echo "$role $password" >> "$list"
    fi
done
# The key of the two proxies that count together: 48 random bytes that only
# the user of the proxies can read. Made once and kept with its volume.
key=/fleet/behavior.key
if [ ! -s "$key" ]; then
    head -c 48 /dev/urandom > "$key.new"
    chmod 600 "$key.new"
    mv "$key.new" "$key"
fi
echo "Accounts of the web UI, name and password:"
cat "$list"
