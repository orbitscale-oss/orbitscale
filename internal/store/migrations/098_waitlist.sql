-- Public waitlist emails collected from the marketing site.
CREATE TABLE IF NOT EXISTS waitlist_signups (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email      text NOT NULL,
    source     text NOT NULL DEFAULT 'landing',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS waitlist_signups_email_lower_idx
    ON waitlist_signups (lower(email));
