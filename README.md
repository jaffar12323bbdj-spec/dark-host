# DARK HOST

A starter website-hosting platform built with Flask and SQLite.

## Features
- User registration and login
- Password hashing
- User dashboard
- Upload a ZIP containing a static website
- Publish the website at `/sites/<project-slug>/`
- Delete published websites
- ZIP path traversal, symlink, file-count and expanded-size checks
- Uploaded websites receive a restrictive Content Security Policy sandbox

## Important limitations
This is an MVP starter, not a production-scale hosting provider. It serves static websites only (HTML, CSS, JavaScript, images and other static assets). It does not run PHP, Python, Node apps, databases, or server-side code uploaded by users.

Before accepting real public users:
- Set a long random `SECRET_KEY` environment variable.
- Set `COOKIE_SECURE=1` when HTTPS is enabled.
- Use a persistent disk for `storage/`.
- Add rate limiting, email verification, password reset, backups, quotas and monitoring.
- Consider serving user sites from a separate domain with wildcard DNS and HTTPS for stronger isolation.
- Review hosting-provider terms and configure resource limits.

## Run locally on Windows

1. Install Python 3.11 or newer from https://www.python.org/downloads/
2. Open Command Prompt in this folder.
3. Run:

   ```bash
   py -m venv .venv
   .venv\Scripts\activate
   py -m pip install -r requirements.txt
   py app.py
   ```

4. Open http://127.0.0.1:5000

## Deploy
Deploy this folder to a Python hosting service that supports Flask/Gunicorn and persistent storage.
Set the start command to:

```bash
gunicorn app:app --workers 2 --bind 0.0.0.0:$PORT
```

Set environment variables:
- `SECRET_KEY`: a long random secret
- `COOKIE_SECURE`: `1` when the site is served over HTTPS

The `storage` folder must persist between restarts and deployments, otherwise user accounts and uploaded sites will be lost.

## Upload format
Users upload one `.zip` file. The ZIP must contain `index.html` at its top level, for example:

```text
my-website.zip
  index.html
  style.css
  script.js
  images/
    logo.png
```
