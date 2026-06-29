
sudo FORCE=1 \ 
    ACIRO_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)" \
    HEADSCALE_URL="https://siimpli-mineit.duckdns.org" \
    TS_AUTHKEY="hskey-auth-gszSFrC0v2O2--jkMugjNiUP8aXKj6I-zNdZr1JxsRBywHt0LpjknKGAKjWE2B-EVKtwuSsS_vXon" \
    bash infra/jetson-bootstrap.sh