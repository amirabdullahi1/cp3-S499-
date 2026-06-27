mkdir 
sudo FORCE=1 \ 
    ACIRO_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)" \
    HEADSCALE_URL="https://..." \
    TS_AUTHKEY="..." \
    bash infra/jetson-bootstrap.sh