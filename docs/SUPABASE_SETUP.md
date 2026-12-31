# Accounts in Supabase

Optional. Without it accounts are kept on this laptop and everything works. With it accounts live in your own PostgreSQL database and a forgotten password can be reset by email.

The page **People & Account, Cloud accounts** in SentinelAI shows the same steps, a button that copies the SQL, and links to your project once it is connected.

1. **Create a project** at <https://supabase.com/dashboard/new>. The database password it asks for is not needed by SentinelAI.
2. **Create the tables.** In the project open **SQL Editor**, paste all of `supabase/migrations/20261230_sentinelai_accounts.sql`, press **Run**. Running it twice does no harm.
3. **Allow the reset link.** **Authentication, URL Configuration**: Site URL `http://127.0.0.1:8001/login`, and add the same address under Redirect URLs.
4. **Copy two values.** The Project URL (`https://<ref>.supabase.co`), and from **Project Settings, API Keys** the **Publishable key** (`sb_publishable_...`).
   Never use the secret key (`sb_secret_...`) or `service_role`. SentinelAI refuses them.
5. **Connect.** Enter both on **Cloud accounts**, press **Check**, then **Save**. No restart. They are stored in `data/platform/auth/supabase.json`, which Git ignores. Or copy `.env.example` to `.env` and fill them in there; `.env` wins.
6. **Become its administrator.** Sign out, press **Create an account**, and confirm the email. Then run once in the SQL Editor, with your address:

   ```sql
   select private.make_first_administrator('you@example.com');
   ```

   It works only while there is no administrator and cannot be called from the website. After that you promote people under **People**.

## Emails

Supabase's built-in email service only sends to members of your Supabase project and only a few messages per hour. For classmates either turn off **Confirm email** (Authentication, Sign In / Providers, Email), or connect your own mail server under Authentication, Emails, SMTP Settings. Without a mail server their password reset does not arrive either.

## Your links

`<ref>` is the first part of your Project URL. The Cloud accounts page shows these filled in.

| | |
|---|---|
| Project dashboard | `https://supabase.com/dashboard/project/<ref>` |
| Database tables | `https://supabase.com/dashboard/project/<ref>/editor` |
| Authentication users | `https://supabase.com/dashboard/project/<ref>/auth/users` |
| SentinelAI login | `http://127.0.0.1:8001/login` |

## What the database enforces

* Everybody reads only the own profile; an active administrator reads all.
* Role, activation and email cannot be written directly, not even by an administrator: only through `admin_update_user`, which checks the caller and refuses changes to oneself.
* A role in the sign-up request is ignored. New profiles are Viewers.
* The audit log can be read by administrators and changed by nobody through the API.
