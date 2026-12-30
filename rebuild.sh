#! /bin/bash

# Development script to quickly reinstall server for testing

if [[ -z "$1" ]]; then
    echo "Missing IP for certificate generation!"
    exit 1
fi

sudo systemctl stop passwdmngrd.service
make
sudo make install
sudo make gen-certs CA_DAYS=365 CERT_DAYS=30 CERT_IP=$1
sudo systemctl start passwdmngrd.service
