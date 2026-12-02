#!/bin/sh
set -eu

secret_dir=/run/dolibarr_app_secret
secret_file="$secret_dir/internal-secret"
mkdir -p "$secret_dir"

if [ ! -s "$secret_file" ]; then
  secret_tmp="$secret_file.tmp.$$"
  openssl rand -hex 32 > "$secret_tmp"
  chmod 0444 "$secret_tmp"
  mv "$secret_tmp" "$secret_file"
fi

exec su-exec node node server.js
