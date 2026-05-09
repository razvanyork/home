#!/bin/bash
#setting up pi for static IP
sudo nmcli con mod "netplan-eth0" \
  ipv4.method manual \
  ipv4.addresses "192.168.1.252/24" \
  ipv4.gateway "192.168.1.1" \
  ipv4.dns "127.0.0.1 1.1.1.1" \
  connection.autoconnect yes \
  connection.autoconnect-priority 100

sudo nmcli con up "netplan-eth0"


sudo nmcli con mod "netplan-wlan0-Mistress" \
  ipv4.method manual \
  ipv4.addresses "192.168.1.253/24" \
  ipv4.gateway "192.168.1.1" \
  ipv4.dns "127.0.0.1 1.1.1.1" \
  connection.autoconnect yes \
  connection.autoconnect-priority 100

sudo nmcli con up "netplan-wlan0-Mistress"


# eth0 fallback
sudo nmcli con add \
  type ethernet \
  con-name "netplan-eth0-dhcp" \
  ifname eth0 \
  ipv4.method auto \
  connection.autoconnect yes \
  connection.autoconnect-priority 10

# wlan0 fallback
sudo nmcli con add \
  type wifi \
  con-name "netplan-wlan0-dhcp" \
  ifname wlan0 \
  ssid "Mistress" \
  ipv4.method auto \
  connection.autoconnect yes \
  connection.autoconnect-priority 10

#fix for tailscale breaking local - https://gemini.google.com/app/eb9e3ddaf725bf9c
sudo ip rule add to 192.168.1.0/24 priority 2500 lookup main
