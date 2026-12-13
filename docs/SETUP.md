# Setting up CyberTrace on your computer

This guide takes you from nothing to the dashboard running, step by step. It takes about 15 minutes the first time.
Every command goes into a **terminal**:

- **Windows:** open **PowerShell** (Start menu, type "PowerShell").
- **Mac:** open **Terminal** (Spotlight, type "Terminal").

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
| `REVIEWER_USERNAME` / `REVIEWER_PASSWORD` | The login for approving actions in the dashboard. Change the password. |

Never commit `.env` or share the key: it is already in `.gitignore`.

## 5. Check everything works

```bash
cd backend
pytest                                # expected: 100 passed
ruff check .                          # expected: All checks passed!
python scripts/run_scenarios.py       # expected last line: All scenarios passed.
python scripts/check_gemini.py        # only with a key: OK  model=...
```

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

## Common problems

| What you see | What to do |
| --- | --- |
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
| `Gemini did not answer within 60 s` | Google is slow or unreachable: check the internet, retry the case with **Run the agent again**, or raise `GEMINI_TIMEOUT_SECONDS` in `.env` |
| A case shows `FAILED` | Read the red message on the case page, fix the cause, then click **Run the agent again** |
| Want a clean start | Stop uvicorn, then `python scripts/demo_setup.py --reset` in `backend` |
