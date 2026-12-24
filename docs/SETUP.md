# Setting up CyberTrace on your computer

This guide takes you from nothing to the dashboard running, step by step. It takes about 15 minutes the first time.
Every command goes into a **terminal**:

- **Windows:** open **PowerShell** (Start menu, type "PowerShell").
- **Mac:** open **Terminal** (Spotlight, type "Terminal").
- **Windows with WSL (Ubuntu)**, which the team uses from Dec 16: see [WSL (Ubuntu) on Windows](#wsl-ubuntu-on-windows)
  below, then use the Mac/Linux commands everywhere.

Lines starting with `#` are comments: don't type them.

## 1. Install the tools (once)

| Tool | Version | Check it with | Get it from |
| --- | --- | --- | --- |
| Git | any | `git --version` | https://git-scm.com/downloads |
| Python | 3.11 or newer | `python --version` (Windows: also try `py --version`) | https://www.python.org/downloads/ (Windows: tick **Add python.exe to PATH**) |
| Node.js | 20 or newer | `node --version` | https://nodejs.org (the LTS version) |

Close and reopen the terminal after installing, so it finds the new programs.

## 2. Get the code (once)

```bash
git clone https://github.com/SAYUSH04/CyberTrace.git
cd CyberTrace
```

Already have it? Go into the folder and get the latest version instead:

```bash
cd CyberTrace
git checkout main
git pull
```

## 3. Set up Python (once)

All of this runs in the `CyberTrace` folder.

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e "backend[dev]"
copy .env.example .env
```

**Mac / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e "backend[dev]"
cp .env.example .env
```

After the activate line, your prompt starts with `(.venv)`. **Every new terminal needs the activate line again**
before running backend commands.

## 4. Fill in `.env`

Open the `.env` file in the `CyberTrace` folder with any text editor (VS Code, Notepad).

| Setting | What to put |
| --- | --- |
| `LLM_PROVIDER` | `fake` to demo with canned answers (no key, always works). `gemini` to use the real model. |
| `GEMINI_API_KEY` | Your key from Google AI Studio (https://aistudio.google.com). Only needed for `gemini`. |
| `GEMINI_MODEL` | A model your key can use, as listed in AI Studio. |
| `GEMINI_FALLBACK_MODEL` | Used when `GEMINI_MODEL` stays busy (503) after the retries. Empty = no fallback. |
| `GEMINI_MAX_RETRIES` | How many times to retry a busy (503) or over-quota (429) answer, waiting 2 s, 4 s, 8 s. |
| `REVIEWER_USERNAME` / `REVIEWER_PASSWORD` | The login for approving actions in the dashboard. Change the password. |

Never commit `.env` or share the key: it is already in `.gitignore`.

**Keeping the key safe.** Putting the key in `.env` is fine: `.env` is ignored by git, so `git add .` never picks it
up. Just never use `git add -f .env`, never paste the key into chat, issues or screenshots, and if it ever leaks,
delete it in AI Studio and make a new one. The repository is public, so a leaked key would be found quickly.

**On GitHub Codespaces** you can skip the key in `.env` entirely: on GitHub open your profile picture, then
**Settings → Codespaces → Secrets → New secret**, name it `GEMINI_API_KEY`, paste the key, and pick the CyberTrace
repository. Restart the codespace. The app reads environment variables before `.env`, so the secret is used
automatically (leave `GEMINI_API_KEY` out of `.env`, or leave the placeholder there).

## 5. Check everything works

```bash
cd backend
pytest                                # expected: all passed, 0 failed
ruff check .                          # expected: All checks passed!
python scripts/run_scenarios.py       # expected last line: All scenarios passed.
python scripts/check_gemini.py        # only with a key: OK  model=...
```

## 5b. Test with the real Gemini (live)

In `.env` set `LLM_PROVIDER=gemini`, then from `backend` with the venv active:

```bash
git checkout main && git pull         # get the latest fixes first
python scripts/check_gemini.py        # expected: OK  model=gemini-3.5-flash-lite (or the fallback model)
python scripts/run_scenarios.py --live                      # all 17 scenarios, 10 s apart
python scripts/run_scenarios.py --live h_prompt_injection   # just one scenario again
```

- Messages like `Gemini gemini-3.5-flash-lite busy (503 ...); retry 1 of 3 in 2 s` are normal: Google is overloaded and
  the code waits and tries again, then switches to `GEMINI_FALLBACK_MODEL`. Each scenario line shows which model
  answered.
- If a scenario still fails with 503 or 429, wait a few minutes and re-run just that scenario, or increase the gap
  with `--pause 20`.
- A scenario that fails for any other reason (e.g. `does not cite noise`, `confidence not overstated`) is a real
  finding about the prompt: copy the XX lines and share them.

## 6. Run it (every time)

You need **two terminals**, both in the `CyberTrace` folder.

**Terminal 1, the backend** (activate the venv first, as in step 3):

```bash
cd backend
uvicorn app.main:app --reload
```

Leave it running. http://127.0.0.1:8000/docs shows the API.

**Terminal 2, the dashboard:**

```bash
cd frontend
npm install       # first time only
npm run dev
```

Open http://localhost:5173 in the browser.

To stop either one, click its terminal and press `Ctrl + C`.

## WSL (Ubuntu) on Windows

WSL runs a real Linux terminal inside Windows, so every command in this guide works as written for Mac/Linux.

**Once, in PowerShell as administrator:** `wsl --install -d Ubuntu`, restart, then open **Ubuntu** from the Start
menu and pick a username and password.

**Once, in the Ubuntu terminal:**

```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip
# Node 22 (the dashboard needs Node 20.19 or newer; Ubuntu's own package is too old)
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs
python3 --version && node --version          # expected: Python 3.12.x, v22.x

mkdir -p ~/projects && cd ~/projects
git clone https://github.com/SAYUSH04/CyberTrace.git
cd CyberTrace
python3 -m venv .venv
source .venv/bin/activate                    # the prompt now starts with (.venv)
pip install -e "backend[dev]"
cp .env.example .env
```

**Every time:** open Ubuntu, then `cd ~/projects/CyberTrace && source .venv/bin/activate`.

Tips:

- Keep the project in `~/projects` (the Linux side). Under `/mnt/c/...` everything runs several times slower.
- Edit files with VS Code: install the **WSL** extension, then run `code .` in the project folder.
- The browser on Windows opens http://localhost:5173 and http://127.0.0.1:8000/docs as usual.
- `git push` asks for a GitHub login: use a personal access token as the password, or run `gh auth login`
  after `sudo apt install -y gh`.

## Common problems

| What you see | What to do |
| --- | --- |
| `python: command not found` (WSL) | Use `python3`, or activate the venv first: inside it `python` works |
| `npm run build` says Node is too old (WSL) | Install Node 22 as in the WSL section, then `node --version` |
| `python` is not recognized (Windows) | Use `py` instead of `python`, or reinstall Python with **Add python.exe to PATH** ticked |
| `Activate.ps1 cannot be loaded because running scripts is disabled` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, answer `Y`, then activate again |
| `pytest`, `ruff` or `uvicorn` is not recognized | The venv isn't active: run the activate line from step 3 |
| `ModuleNotFoundError: No module named 'app'` | You're in the wrong folder: `cd backend` first |
| `No module named 'fastapi'` (or another package) | Run `pip install -e "backend[dev]"` from the `CyberTrace` folder with the venv active |
| `[Errno 10048]` / `address already in use` on port 8000 | Another uvicorn is still running: close that terminal or press `Ctrl + C` in it |
| Dashboard says "Cannot reach the backend" | Terminal 1 isn't running, or it stopped with an error: look at it |
| `npm` is not recognized | Install Node.js (step 1), then reopen the terminal |
| "Wrong reviewer username or password" | Use the values from `.env`, then restart uvicorn after changing `.env` |
| `GEMINI_API_KEY is empty` | Put your key in `.env` (the placeholder text counts as empty) |
| `API key not valid` | The key is wrong or was deleted: make a new one in AI Studio |
| `404 ... model not found` | Set `GEMINI_MODEL` to a model listed in AI Studio |
| `429 RESOURCE_EXHAUSTED` | Free quota used up: wait a minute, or switch to `LLM_PROVIDER=fake` for the demo |
| `503 UNAVAILABLE ... high demand` | Google is overloaded. The code already retries and then uses the fallback model; if it still fails, wait a few minutes and re-run |
| `400 INVALID_ARGUMENT ... additional_properties` | Fixed on Day 9: run `git pull` to get the fix |
| `Gemini did not answer within 60 s` | Google is slow or unreachable: check the internet, retry the case with **Run the agent again**, or raise `GEMINI_TIMEOUT_SECONDS` in `.env` |
| A case shows `FAILED` | Read the red message on the case page, fix the cause, then click **Run the agent again** |
| Want a clean start | Stop uvicorn, then `python scripts/demo_setup.py --reset` in `backend` |
