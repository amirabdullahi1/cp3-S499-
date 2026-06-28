
sudo FORCE=1 \ 
    ACIRO_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)" \
    HEADSCALE_URL="https://siimpli-mineit.duckdns.org" \
        TS_AUTHKEY="hskey-auth-w2rYO1-BtlJl-y8izGcKtJkeUqxobb25shuZX-UO2g9QUSQ8E1LOSJUqDWeFomNqRitcBSZsa15FW" \
    bash infra/jetson-bootstrap.sh