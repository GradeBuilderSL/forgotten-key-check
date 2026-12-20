# Forgotten Key Check

A free check that looks for **forgotten API keys in the whole history** of your public GitHub or GitLab repositories. Not only in today's files: in every old commit, on every branch.

## Three steps on GitHub

1. Click [**Use this template**](https://github.com/GradeBuilderSL/forgotten-key-check/generate) and create a **Private** copy under your account. In a public copy the check refuses to run.
2. In your copy open **Actions** (press the button to enable workflows if GitHub asks), choose **Forgotten Key Check** and press **Run workflow**.
3. Open the finished run and read the report under **Summary**. If there is a key in it, turn the key off at the service first, then clean up.

Details are [below](#run-it-on-github-about-3-minutes). On GitLab? [Go here](#run-it-on-gitlab).

## Why it exists

A key was committed to a public repository by accident, the file was deleted the next day, but the key was not revoked and stayed in git history. Eleven months later someone else used it and spent $4,431.28 in four days (December 16 to 19, 2026). Deleting a file does not delete it from history. This tool helps you find such keys before someone else does. [The full story and a guide](https://gradebuilder.eu/en/leak-check/).

It is made for people who are not security experts. You don't install anything. It runs inside your own private copy, on GitHub's or GitLab's machines, and the report is visible only to you.

## What you get

A short report like this (keys are always masked):

| Service | Key (masked) | Repository | File | First committed | Still in current files? |
|---|---|---|---|---|---|
| Alibaba Cloud Model Studio (Qwen / DashScope) | `sk-cf...8c13` | you/old-project | `app/.env copy` line 3 | 2026-01-23 | no, only in history |

Then what to do, in order, with a link for each service where you turn the key off.

## Run it on GitHub (about 3 minutes)

1. Sign in to GitHub and open this repository's page.
2. Click the green **Use this template** button, then **Create a new repository**.
3. Pick your account as the owner, give the copy any name, and select **Private**. This matters: the check refuses to run in a public copy, because then everyone could read the report.
4. Click **Create repository**.
5. In your new copy open the **Actions** tab. If GitHub asks, click **I understand my workflows, go ahead and enable them**.
6. Click **Forgotten Key Check** on the left, then **Run workflow**, then the green **Run workflow** button.
7. Wait until the run turns green or red (a few minutes; more if you have many repositories). Click the run. The report is on the run's page under **Summary**, and as a downloadable file at the bottom (**Artifacts**).

A **red** run means it found possible keys (or could not check something). That is on purpose: GitHub emails you about failed runs, so you hear about it.

After that it runs by itself **every Monday**. GitHub pauses scheduled runs in repositories with no activity for 60 days; if that happens, open Actions and click **Enable workflow**.

## Run it on GitLab

1. Sign in to GitLab. Click **New project**, then **Import project**, then **Repository by URL**.
2. Paste this repository's address as the Git repository URL.
3. Choose your personal namespace (or your group), and set **Visibility level: Private**.
4. Click **Create project**.
5. In the new project open **Build > Pipelines > Run pipeline**, then **Run pipeline**.
6. When the job finishes, open it. The report is in the job log, and as a file under **Job artifacts > Browse**.
7. For a weekly check: **Build > Pipeline schedules > New schedule**, pick a weekly interval, save.

GitLab.com may ask you to verify your account (for example with a card or phone) before it lets pipelines run on its shared machines. That is GitLab's anti-abuse rule, not ours, and the check itself costs nothing.

## What is checked

* **Every public repository of the account that owns the copy.** On GitHub also public gists and repository wikis. If the copy lives in an organisation or a GitLab group, the organisation's or group's public repositories are checked.
* **The whole history**: all branches, all tags, every version of every text file up to 2 MB, including deleted files.
* **Key formats** of AI services (OpenAI, Anthropic, Google Gemini, DeepSeek, Alibaba Model Studio / Qwen, Xiaomi MiMo, Moonshot / Kimi, Groq, OpenRouter, Hugging Face, xAI, Replicate), clouds and databases (AWS, Alibaba Cloud AccessKey, Google service account files, Supabase service keys, database connection strings with a password), payments and email (Stripe, SendGrid, Twilio), bots and developer tools (Telegram, Slack, Discord webhooks, GitHub, GitLab, npm, PyPI, private keys).
* **Any non-empty secret in `.env` files and their copies**: `.env`, `.env.local`, `.env.bak`, `.env copy`, `.env.example` (real keys end up there too).
* Many services use the same `sk-...` shape. The tool decides whose key it is from the variable name and the lines around it (`DASHSCOPE_API_KEY`, `base_url=https://api.deepseek.com` and so on). If it can't tell, it says "service not clear".
* Obvious placeholders (`your-key-here`, `xxxx`, `changeme`, `${VAR}`, `localhost`) are ignored.

## What this check does NOT see

Nothing found is good news, **not a guarantee**. The check does not see:

* **Private repositories.** The idea is that strangers can't see them either. If you make one public later, run the check again first.
* **Other accounts and forks.** If someone forked your repository while the key was there, their copy keeps it. Only turning the key off helps.
* **Keys that were already copied.** Bots read new public commits within minutes. If a key was ever public, assume it is known.
* **Keys outside git**: website JavaScript, mobile apps, Docker images, Jupyter notebook outputs, screenshots, chat messages, Postman collections, AI agent and MCP config files on your laptop.
* **Images, PDFs, archives, binary files and text files over 2 MB.**
* **Unusual key shapes** that are not in the list and not in a `.env` file.
* **Whether a key still works.** We never send your keys anywhere, so every finding is a "possible key". Check it in the service's console.

## Safety rules the code follows

* A found key is **never printed, saved or sent in full**. Only a mask such as `sk-cf...8c13` (first 5 and last 4 characters) appears in logs, the report and artifacts.
* The check **refuses to run in a public copy**.
* It checks **only the owner of the copy**. There is no field for someone else's name.
* It **never tests keys** against the services.
* The token is **read-only** (`contents: read`), and public repositories are cloned **anonymously**. Code from your repositories is **never executed**: the tool only reads git objects, with hooks switched off.
* No dependencies: one Python file with the standard library, easy to read before you run it. Tests generate fake keys on the fly, so this repository contains no key-shaped strings.

## What to do if something is found

1. **Turn the key off** at the service (the report has a link for each one). Deleting the file, the commit or the repository is not enough.
2. **Check the spending** for the last weeks.
3. **Set a spending limit, turn on budget alerts, and remove the card** from services you no longer use.
4. **Only then clean the history**, or simply make the repository private or delete it. GitHub's guide: [Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

## How to remove the copy

* **GitHub**: your copy > **Settings** > at the bottom **Delete this repository**. Or keep it and turn off the weekly run: **Actions** > **Forgotten Key Check** > **⋯** > **Disable workflow**.
* **GitLab**: your project > **Settings > General > Advanced > Delete project**. Or remove the schedule under **Build > Pipeline schedules**.

Reports kept as artifacts are deleted automatically after 14 days.

## Run the tests

```
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE). Made by [GradeBuilder](https://gradebuilder.eu/leak-check). The story and a longer guide: [gradebuilder.eu/leak-check](https://gradebuilder.eu/leak-check).
