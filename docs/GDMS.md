# GDMS integration

The verified API pattern uses GET `/oapi/oauth/token` with `grant_type=password`, username, client ID, client secret and a lowercase SHA-256 digest of the lowercase hexadecimal MD5 password digest. HTTPS is mandatory. The API requires these values in query parameters; never log request URLs or copy them to tickets. The password remains in a root-only configuration file. The derived password is computed in memory.

After authentication, GET `/oapi/v1.0.0/org/list` lists available organizations. Select one explicitly; this avoids dependency on a default organization. POST `/oapi/v1.0.0/device/list` sends `orgId`, `pageNum`, `pageSize` in its JSON body. POST `/oapi/v1.0.0/device/account/status` sends `orgId` and a MAC without colons. Map `data.sipAccountInfoList[].sipUserId` to the device MAC, and retain the account index. The device-level `accountStatus` is not an extension number. The optional SIP account list is not the primary mapping source.

Signed requests preserve the observed signing convention and compact JSON body hashing. The client caches tokens in memory for the lifetime of the client instance and reauthenticates after expiry; OAuth refresh-token rotation is not implemented. No token is persisted to disk. Hourly inventory jobs can create a new client and authenticate again.

## Troubleshooting

- HTTP 400/401 during authentication: verify region and credentials; avoid repeated attempts.
- HTTP 405: verify endpoint method against the relevant regional API.
- GDMS retCode 14007: select an explicit organization using the setup wizard.
- Empty inventory: verify organization access, device assignments and SIP account status. Do not assume that every configured SIP account belongs to a monitored Asterisk extension.

```bash
sudo python3 /opt/peerwatch/gdms_sync.py --auth-test
sudo python3 /opt/peerwatch/gdms_sync.py --probe
sudo python3 /opt/peerwatch/gdms_sync.py --api --dry-run
```

The inventory dry run does not upsert device rows; it can initialize SQLite schema. For enrolled devices the [Grandstream task API](https://documentation.grandstream.com/knowledge-base/gdms-api-guide/) receives one signed POST to `task/add` with a single colon-separated MAC. A zero integer retCode acknowledges submission only. PeerWatch uses subsequent Asterisk polls to determine recovery. Validate the API response and device behavior on your own lab hardware before deployment. See the vendor documentation at https://doc.grandstream.dev/ for regional and version differences.
