# web-by-c

A small web app with a login page, written in plain C for Windows. It uses only
what comes with Windows: Winsock for HTTP and BCrypt (CNG) for password hashing.

## Run it

You need the Visual Studio C++ tools ("Build Tools for Visual Studio" with the
"Desktop development with C++" workload).

```powershell
.\build.bat
.\web.exe adduser yourname
.\web.exe
```

Then open <http://127.0.0.1:8080>. For another port, use `.\web.exe 9000`.

## How it works

| Route          | What it does                                      |
| -------------- | ------------------------------------------------- |
| `GET /`        | Home page; redirects to `/login` if not signed in |
| `GET /login`   | Login form                                        |
| `POST /login`  | Checks the password and starts a session          |
| `POST /logout` | Ends the session                                  |

- The server is in `src/main.c`, and the pages are in `public/`.
- `users.txt` holds salted PBKDF2-SHA256 hashes, never passwords. Git ignores it.
- Sessions last 30 minutes and are kept in memory, so a restart signs everyone out.

## Limits

The server accepts connections from this computer only. Before putting it on a
network, add HTTPS (for example with a reverse proxy), the `Secure` cookie flag
and a limit on login attempts.
