# Password Manager Server

Supported operating systems:
- Linux 64-bit using systemd

## Installation

Run:
```
# To install server:
git clone https://github.com/Samuelf09-Java/passwdmngr-server.git
cd passwdmngr-server
make
sudo make install

# Replace example config with your own domain names, ip addresses, and certificate validity periods
sudo make gen-certs \
    CERT_HOSTNAME=passwdmngr.example.com \
    CERT_DNS=passwdmngr.example.com,password-server \
    CERT_IP=192.168.1.10,10.0.0.5 \
    CERT_DAYS=730 \
    CA_DAYS=3650

sudo systemctl start passdwmngrd.service

# To enable server at boot:
sudo systemctl enable passwdmngrd.service
```

View logs: `sudo journalctl -u passwdmngrd -f`

- Note: This server is currently configured to run as root; however, I may consider making it non-privileged in the future.

### Hosting

You will need a way to expose your server to a network for clients to connect to, either by connecting it to a private local network or by renting a VPS, data center space, or a business-grade ISP plan that lets you host servers on a static public IP.

#### Recommended setup for a small public server (using a VPS):
- Run server on Raspberry Pi or other dedicated hardware
- Setup VPS service like Hostinger, running a minimal linux system
- Create ssh tunnel between local server and VPS; run as a systemd service
- Clients connect to VPS ip & VPS forwards raw TCP to local server
- _The reason for running the server locally instead of on the VPS is to retain more explicit control over it, so it is easier to do maintenance, make backups, temporarily disable it, etc. This would be a good setup for a private server run by a single company, group of friends, etc., instead of making the service publicly available. A VPS is an easier way to host an access point to a small server rather than renting physical space for your own server at a data center, or changing to a business ISP plan. Of course, for maximum security in an organization, it would be best to run this software on an internal server rather than as a public service._

## SMTP Verification

This server stores user data keyed by email & user id. SMTP verification of emails via six-digit codes is disabled by default. To configure SMTP verification, enter the credentials for your smtp server in `/var/lib/passwdmngrd/smtp.conf` and set `use_smtp_verification=true`. If smtp is not configured properly and libcurl cannot send the email, the server will return an error on every CREATEACCOUNT request until resolved.
