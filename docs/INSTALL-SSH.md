# Install or repair AI-Board-VPN through SSH

Portainer is the normal ASUS AI Board deployment path. This terminal path is for Docker hosts where SSH access is actually available.

The tracked `server/portainer-current.yaml` is only a reproducible image-only **template/baseline**. Terminal install/upgrade deliberately rejects it as a current release. First obtain and verify the generated `RouterVPN-Portainer-<release-sha>.yaml` from the **Materialize exact-head production compose** job in the **AI-Board-VPN Release** workflow for the exact release SHA, following `docs/PRODUCTION-RELEASE.md`.

Then:

```bash
git clone https://github.com/Eabusham2/AI-Board-VPN.git
cd AI-Board-VPN
export ROUTER_VPN_PRODUCTION_COMPOSE=/absolute/path/RouterVPN-Portainer-<release-sha>.yaml
sudo -E ./server/install.sh
```

The repository is public; a Git token is not normally required. `server/install.sh` verifies the generated release header, exact custom-image pins, matching broker provenance and image-only contract before Docker runs.

Update later with the newly verified generated compose for the target release:

```bash
export ROUTER_VPN_PRODUCTION_COMPOSE=/absolute/path/RouterVPN-Portainer-<release-sha>.yaml
sudo -E ./server/upgrade.sh
```

or:

```bash
export ROUTER_VPN_PRODUCTION_COMPOSE=/absolute/path/RouterVPN-Portainer-<release-sha>.yaml
sudo -E ./server/manage.sh
```

Diagnostics:

```bash
sudo bash server/scripts/doctor-current.sh
```

Setup Center:

```text
http://AI_BOARD_IP:8786/
```

Client downloads use the exact-SHA GitHub Release first and matching Actions artifacts second. Only Windows installed and Portable packages support a router-local fallback. A package and its workspace remain available for 30 minutes from READY, or until cancellation, deletion or service shutdown.

Do not WAN-forward `8786`.
