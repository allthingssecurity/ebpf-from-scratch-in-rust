#!/bin/sh
# Create the honeytoken the config names: a fake credentials file.
sudo install -d /srv/shopwatch/.aws
[ -f /srv/shopwatch/.aws/credentials ] || printf '%s\n' '[default]' \
  'aws_access_key_id = AKIAIOSFODNN7EXAMPLE' \
  'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' |
  sudo tee /srv/shopwatch/.aws/credentials >/dev/null
