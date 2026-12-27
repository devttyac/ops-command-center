# Linux Host Collector Setup

Copy `collector/host_collector.py` to `~/.local/libexec/ops-cc/host_collector.py`, create `~/.config/ops-cc/config.json` (`chmod 0600`), and install the systemd user timer:

```bash
install -D -m 0755 collector/host_collector.py ~/.local/libexec/ops-cc/host_collector.py
install -D -m 0644 deploy/linux-host/occ-collector.service ~/.config/systemd/user/occ-collector.service
install -D -m 0644 deploy/linux-host/occ-collector.timer ~/.config/systemd/user/occ-collector.timer
systemctl --user daemon-reload && systemctl --user enable --now occ-collector.timer
```

For privileged key isolation on shared Linux workstations, run `proxy/occ_host_keygate.py` under dedicated user `_occgate` using `deploy/linux-host/occ-host-keygate.service` and point `keygate_url` in `config.json` at `http://127.0.0.1:4198/v1/ingest`.
