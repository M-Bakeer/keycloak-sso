# Custom SSO web app (Kali lab)

This Flask dashboard is the project's custom OpenID Connect client. It uses Keycloak in `ASM-SSO` for Authorization Code login with S256 PKCE, then links to Nextcloud as a second client. Password and TOTP entry stay on Keycloak.

## Where you are now

The summary says Keycloak and PostgreSQL already run in `/home/kali/iam-sso/`, and Keycloak is published at `http://localhost:8080`. It does not say Nextcloud is installed yet. The app can be demonstrated against Keycloak first; Nextcloud is the next integration step.

## 1. Copy this folder into Kali

The files are currently on the Windows Desktop in `custom_webapp`. Copy the whole folder into the Kali VM, for example to:

`/home/kali/iam-sso/custom_webapp/`

Use your VM's shared folder or file transfer. Run the commands below inside Kali, from that folder.

## 2. Set the Keycloak client callback

In Keycloak, open realm `ASM-SSO` → Clients → `Custom-Web-App` → login settings. Keep client authentication on, Standard Flow on, Direct Access Grants off, and PKCE S256 required. Set:

- Valid redirect URI: `http://localhost:5000/callback`
- Valid post-logout redirect URI: `http://localhost:5000/`
- Web origin: `http://localhost:5000`

The earlier wildcard values can work for a lab, but these exact URLs are tighter. Save the client and copy its secret from the Credentials tab. Keep the secret private.

In Keycloak, also make sure OTP is actually required for the demonstration: under **Authentication → Required actions**, enable **Configure OTP** and turn on **Default Action** for new users. For the existing testuser, assign **Configure OTP** under that user's Required User Actions if no OTP credential is enrolled yet. After enrollment, sign out and sign in again; confirm Keycloak asks for a fresh TOTP code. The OTP policy (digits/period) alone only defines code format and does not force the challenge. The default browser flow can treat OTP as conditional on an existing credential. See Keycloak's [authentication flow documentation](https://www.keycloak.org/docs/26.6.4/server_admin/index.html).

If you open the apps from a different computer (for example Windows while Kali is the VM), replace `localhost` everywhere with the Kali VM's reachable IP address. Use that same address in the Keycloak client settings and `.env`. Do not mix `localhost` and the VM IP: the OIDC issuer and redirect URL must agree.

## 3. Create `.env`

Inside Kali:

```bash
cd /home/kali/iam-sso/custom_webapp
cp .env.example .env
nano .env
```

Set `KC_CLIENT_SECRET` to the secret from Keycloak. Replace `FLASK_SECRET` with a fresh random value:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Paste that output as `FLASK_SECRET` in `.env`. The remaining example values match Keycloak at `localhost:8080` and the app at `localhost:5000`. Keep `.env` private; it is excluded from the Docker build and Git.

## 4. Run the app

Your Kali VM is Linux. This Compose file uses host networking so the app container can reach the same `localhost:8080` Keycloak issuer that the browser uses. Start it:

```bash
sudo docker compose up --build -d
sudo docker compose logs -f custom-webapp
```

Open `http://localhost:5000` in a browser running inside Kali. Click **Sign in with SSO**, then sign in as `testuser`. If Keycloak prompts for OTP setup, enroll an authenticator and enter its current six-digit code. After the callback, the app dashboard should show the signed-in user. Use **Sign out** to test logout.

To stop the app:

```bash
sudo docker compose down
```

Host networking is intended here for your local Kali lab. Do not expose this HTTP-only demo to an untrusted network. `COOKIE_SECURE=false` is only for local HTTP; use HTTPS and secure cookies before sharing the app beyond the lab.

## 5. Connect Nextcloud after the Flask login works

Install Nextcloud and its `user_oidc` app, then create a **second** confidential OIDC client in the same `ASM-SSO` realm. Give it its own client secret. Configure Nextcloud with the realm discovery URL:

`http://localhost:8080/realms/ASM-SSO/.well-known/openid-configuration`

Register Nextcloud's exact callback URL in that second Keycloak client. For `user_oidc`, it is commonly `http://localhost:<NEXTCLOUD_PORT>/apps/user_oidc/code`; confirm the callback shown by your installed Nextcloud version. Set `.env` `NEXTCLOUD_URL` to the actual Nextcloud address and restart the app with `sudo docker compose up -d --build`.

Once both clients are in the same realm and use the same browser, Keycloak can reuse its existing SSO session. Each app still has its own local session. Keycloak's realm authentication flow must require OTP for both clients; the Flask dashboard displays that intended policy but does not verify a TOTP code itself.

## If something goes wrong

- **Invalid redirect URI:** compare the full callback in the error with the exact URI saved in the client settings.
- **Connection refused at Keycloak:** check `sudo docker compose ps` in `/home/kali/iam-sso/`. With host networking, Keycloak must be published on Kali's port 8080.
- **Discovery/issuer error:** open `http://localhost:8080/realms/ASM-SSO/.well-known/openid-configuration` in the same Kali environment and make sure `.env` uses the same host and scheme.
- **App fails at startup:** inspect `sudo docker compose logs custom-webapp`; confirm `.env` exists and both secrets are filled in.
- **Nextcloud asks for login again:** use the same browser profile and verify both clients use the same Keycloak realm. Re-prompts can occur if the Keycloak session expires or MFA policy requires a fresh challenge.

Official references: [Nextcloud OpenID Connect authentication](https://docs.nextcloud.com/server/stable/admin_manual/configuration_user/user_auth_oidc.html) and [Keycloak Server Administration Guide](https://www.keycloak.org/docs/26.5.7/server_admin/index.html).

### Optional: show realm roles in the dashboard

The app reads realm roles from the OIDC UserInfo claim `realm_access.roles`. If your Keycloak client does not return that claim, add/enable the built-in `roles` client scope or an equivalent realm-role mapper for `Custom-Web-App`, including the roles claim in UserInfo. Then sign out and sign back in. The app currently shows only the `User` and `Administrator` role names.


