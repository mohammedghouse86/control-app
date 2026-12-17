# Control App

A deliberate test target for a security scanner. All data is made up. Do not put real data in it.

## Run

With Docker:

    docker build -t control-app . && docker run --rm -p 3000:3000 control-app

Without Docker (Node 20 or newer), after one `npm install`:

    npm start

Then open http://localhost:3000. Set `PORT` to use another port.

## Accounts

| Username | Password          | Role  | Sign in at                |
| -------- | ----------------- | ----- | ------------------------- |
| `alice`  | `Alice-Test-2026` | user  | `/login`                  |
| `bob`    | `Bob-Test-2026`   | user  | `/login`                  |
| `admin`  | `Admin-Test-2026` | admin | `/admin/login` or `/login` |

## Reset the data

Sign in as `admin`, open **Admin**, press **Reset data**. Restarting the app also resets it.
Data and sessions live in memory, so run a single instance.

## Check the behaviour

    npm run verify                          # starts its own copy on port 3999
    node verify.js https://your-host        # checks a running copy, then resets its data
