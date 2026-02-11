# VulnDemo App

An intentionally vulnerable Node.js web application for testing AI-powered penetration testing tools like [Shannon](https://github.com/KeygraphHQ/shannon).

**WARNING: This application contains deliberate security vulnerabilities. Do not deploy to production or expose to the public internet.**

## Vulnerabilities Included

| Category                          | Location            | Description                                    |
| --------------------------------- | ------------------- | ---------------------------------------------- |
| SQL Injection                     | `POST /login`       | Raw string interpolation in login query        |
| SQL Injection                     | `GET /search?q=`    | Unsanitized input in note search               |
| Reflected XSS                     | `GET /greet?name=`  | User input rendered directly into HTML         |
| Stored XSS                        | `POST /notes`       | Note body saved and rendered without escaping  |
| SSRF                              | `POST /fetch`       | Server fetches arbitrary user-supplied URLs    |
| Broken Authorization (IDOR)       | `GET /api/users/:id`| No auth check on user data API                 |
| Broken Authorization (IDOR)       | `GET /api/notes/:id`| No auth check on notes API                     |
| Broken Authorization (Admin)      | `GET /admin/users`  | Admin panel accessible without authentication  |

## Quick Start

```bash
npm install
npm start
```

The app runs at `http://localhost:3000`.

## Using with Shannon

```bash
# Copy this repo into Shannon's repos directory
cp -r . /path/to/shannon/repos/vuln-demo-app

# Start a Pinggy tunnel
ssh -p 443 -R0:localhost:3000 a.pinggy.io

# Launch Shannon against the Pinggy URL
./shannon start URL=https://your-pinggy-url REPO=vuln-demo-app
```
