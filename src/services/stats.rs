// src/services/stats.rs

//! `evnx-server stats [--json]`: account, plan and subscription counts for the
//! operator, so "how many users, how many paying" needs no SQL.
//!
//! Read only, and counts only: no email address, id or name leaves the
//! database. Every query runs in one `REPEATABLE READ READ ONLY` transaction,
//! so the numbers describe a single moment and add up with each other.
//!
//! Two answers to "paid", both printed, because they differ:
//!
//! * **Users by plan.** `own` is `users.plan`, what the account pays for
//!   itself. `effective` is the plan that applies to it, a seat in a live
//!   organisation included: the rule of [`crate::services::quota::resolve_plan`]
//!   (`COALESCE(org plan, user plan)`). A team seat makes a free account
//!   `team` here.
//! * **Paying organisations.** Billing is per organisation (Paddle). An
//!   organisation pays while its subscription is `active` or `past_due`
//!   (Paddle is still collecting), or `canceled` with `current_period_ends_at`
//!   still ahead (the period was paid for). `trialing` and `paused` do not
//!   count; they are shown under the subscription breakdown.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;

/// What the command prints. `--json` prints exactly this.
#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub generated_at: DateTime<Utc>,
    pub users: UserStats,
    pub organizations: OrgStats,
    pub vaults: VaultStats,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct UserStats {
    /// Every row in `users`, deactivated accounts included.
    pub total: i64,
    pub active: i64,
    pub email_verified: i64,
    pub two_factor: i64,
    pub new_7d: i64,
    pub new_30d: i64,
    /// Accounts with a login in the last 30 days.
    pub signed_in_30d: i64,
    /// Active accounts by `users.plan`.
    pub by_own_plan: BTreeMap<String, i64>,
    /// Active accounts by the plan that applies to them, seats included.
    pub by_effective_plan: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct OrgStats {
    /// Live (not deleted) organisations.
    pub total: i64,
    /// Live organisations whose subscription is paid for now (module docs).
    pub paying: i64,
    /// Seats bought by the paying organisations. An organisation with
    /// unlimited seats (`seats IS NULL`) adds nothing here.
    pub paid_seats: i64,
    pub by_plan: BTreeMap<String, i64>,
    /// `subscription_status`; `none` for an organisation that never subscribed.
    pub by_subscription_status: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct VaultStats {
    /// Live (not deleted) vaults.
    pub total: i64,
    pub versions: i64,
}

/// The "paying" condition on `organizations`, shared by the count and the
/// seat sum so the two cannot drift apart.
const PAYING: &str = "(subscription_status IN ('active', 'past_due') \
     OR (subscription_status = 'canceled' AND current_period_ends_at > NOW()))";

/// Collect every count in one read-only snapshot.
pub async fn collect(db: &PgPool) -> Result<Stats, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;

    let (total, active, email_verified, two_factor, new_7d, new_30d, signed_in_30d): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT COUNT(*), \
                COUNT(*) FILTER (WHERE is_active), \
                COUNT(*) FILTER (WHERE email_verified), \
                COUNT(*) FILTER (WHERE totp_enabled), \
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days'), \
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '30 days'), \
                COUNT(*) FILTER (WHERE last_login_at > NOW() - INTERVAL '30 days') \
         FROM users",
    )
    .fetch_one(&mut *tx)
    .await?;

    let by_own_plan = grouped(
        sqlx::query_as("SELECT plan, COUNT(*) FROM users WHERE is_active GROUP BY plan")
            .fetch_all(&mut *tx)
            .await?,
    );

    // One seat per account is the norm; with seats in several organisations
    // the earliest assignment decides, so the count does not change between
    // runs. `resolve_plan` takes whichever row Postgres returns first.
    let by_effective_plan = grouped(
        sqlx::query_as(
            "SELECT COALESCE( \
                        (SELECT o.plan \
                         FROM organization_members m \
                         JOIN organizations o ON o.id = m.org_id AND o.deleted_at IS NULL \
                         WHERE m.user_id = u.id AND m.seat_assigned_at IS NOT NULL \
                         ORDER BY m.seat_assigned_at \
                         LIMIT 1), \
                        u.plan) AS plan, \
                    COUNT(*) \
             FROM users u \
             WHERE u.is_active \
             GROUP BY 1",
        )
        .fetch_all(&mut *tx)
        .await?,
    );

    let (org_total, paying, paid_seats): (i64, i64, i64) = sqlx::query_as(&format!(
        "SELECT COUNT(*), \
                COUNT(*) FILTER (WHERE {PAYING}), \
                COALESCE(SUM(seats) FILTER (WHERE {PAYING}), 0)::BIGINT \
         FROM organizations \
         WHERE deleted_at IS NULL"
    ))
    .fetch_one(&mut *tx)
    .await?;

    let by_plan = grouped(
        sqlx::query_as(
            "SELECT plan, COUNT(*) FROM organizations WHERE deleted_at IS NULL GROUP BY plan",
        )
        .fetch_all(&mut *tx)
        .await?,
    );

    let by_subscription_status = grouped(
        sqlx::query_as(
            "SELECT COALESCE(subscription_status, 'none'), COUNT(*) \
             FROM organizations WHERE deleted_at IS NULL GROUP BY 1",
        )
        .fetch_all(&mut *tx)
        .await?,
    );

    let (vault_total, versions): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM vaults WHERE deleted_at IS NULL), \
                (SELECT COUNT(*) FROM vault_versions)",
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Stats {
        generated_at: Utc::now(),
        users: UserStats {
            total,
            active,
            email_verified,
            two_factor,
            new_7d,
            new_30d,
            signed_in_30d,
            by_own_plan,
            by_effective_plan,
        },
        organizations: OrgStats {
            total: org_total,
            paying,
            paid_seats,
            by_plan,
            by_subscription_status,
        },
        vaults: VaultStats {
            total: vault_total,
            versions,
        },
    })
}

fn grouped(rows: Vec<(String, i64)>) -> BTreeMap<String, i64> {
    rows.into_iter().collect()
}

/// Known keys first, in their natural order, then anything else
/// alphabetically, so an unexpected value is shown rather than hidden.
/// Known keys with no rows print as 0.
fn breakdown(map: &BTreeMap<String, i64>, known: &[&str]) -> String {
    let mut parts: Vec<String> = known
        .iter()
        .map(|k| format!("{k} {}", map.get(*k).copied().unwrap_or(0)))
        .collect();
    parts.extend(
        map.iter()
            .filter(|(k, _)| !known.contains(&k.as_str()))
            .map(|(k, v)| format!("{k} {v}")),
    );
    parts.join(" · ")
}

const PLANS: &[&str] = &["free", "team", "enterprise"];
const STATUSES: &[&str] = &[
    "none", "trialing", "active", "past_due", "paused", "canceled",
];

/// The human-readable report.
pub fn render(s: &Stats) -> String {
    let u = &s.users;
    let o = &s.organizations;
    let v = &s.vaults;
    format!(
        "evnx-server stats ({at})\n\
         \n\
         Users           total {total}  active {active}  verified {verified}  2FA {tfa}\n  \
           new           7 days {n7}  30 days {n30}  signed in in 30 days {seen}\n  \
           own plan      {own}\n  \
           effective     {eff}  (a seat in an organisation counts)\n\
         \n\
         Organizations   live {ototal}  paying {paying}  paid seats {seats}\n  \
           plan          {oplan}\n  \
           subscription  {status}\n\
         \n\
         Vaults          live {vtotal}  versions {versions}\n",
        at = s.generated_at.format("%Y-%m-%d %H:%M UTC"),
        total = u.total,
        active = u.active,
        verified = u.email_verified,
        tfa = u.two_factor,
        n7 = u.new_7d,
        n30 = u.new_30d,
        seen = u.signed_in_30d,
        own = breakdown(&u.by_own_plan, PLANS),
        eff = breakdown(&u.by_effective_plan, PLANS),
        ototal = o.total,
        paying = o.paying,
        seats = o.paid_seats,
        oplan = breakdown(&o.by_plan, PLANS),
        status = breakdown(&o.by_subscription_status, STATUSES),
        vtotal = v.total,
        versions = v.versions,
    )
}

const USAGE: &str = "usage: evnx-server stats [--json]";

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Text,
    Json,
    Help,
}

fn parse_args(args: &[String]) -> Result<Mode, String> {
    let mut mode = Mode::Text;
    for a in args {
        match a.as_str() {
            "--json" => mode = Mode::Json,
            "-h" | "--help" => return Ok(Mode::Help),
            other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
        }
    }
    Ok(mode)
}

/// The `stats` command: arguments after the subcommand name in, process exit
/// code out (0 printed, 1 the database failed, 2 bad arguments).
pub async fn run_command(db: &PgPool, args: &[String]) -> i32 {
    let mode = match parse_args(args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if mode == Mode::Help {
        println!(
            "{USAGE}\n\n\
             Counts of accounts, plans, organisations, subscriptions and vaults.\n\
             Read only; prints no email address or id. --json for scripts."
        );
        return 0;
    }

    let stats = match collect(db).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("stats failed: {e}");
            return 1;
        }
    };

    match mode {
        Mode::Json => match serde_json::to_string_pretty(&stats) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("stats failed: {e}");
                return 1;
            }
        },
        _ => print!("{}", render(&stats)),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn map(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn arguments() {
        assert_eq!(parse_args(&args(&[])), Ok(Mode::Text));
        assert_eq!(parse_args(&args(&["--json"])), Ok(Mode::Json));
        assert_eq!(parse_args(&args(&["--help"])), Ok(Mode::Help));
        assert_eq!(parse_args(&args(&["-h", "--bogus"])), Ok(Mode::Help));
        assert!(parse_args(&args(&["--apply"])).is_err());
    }

    #[test]
    fn breakdown_lists_known_keys_in_order_then_the_rest() {
        let m = map(&[("team", 3), ("free", 10), ("legacy", 1)]);
        assert_eq!(
            breakdown(&m, PLANS),
            "free 10 · team 3 · enterprise 0 · legacy 1"
        );
        assert_eq!(breakdown(&BTreeMap::new(), &["a"]), "a 0");
    }

    #[test]
    fn report_shows_both_answers_to_paid() {
        let s = Stats {
            generated_at: DateTime::parse_from_rfc3339("2026-12-11T02:30:00Z")
                .unwrap()
                .with_timezone(&Utc),
            users: UserStats {
                total: 12,
                active: 11,
                email_verified: 9,
                two_factor: 2,
                new_7d: 1,
                new_30d: 4,
                signed_in_30d: 6,
                by_own_plan: map(&[("free", 10), ("team", 1)]),
                by_effective_plan: map(&[("free", 8), ("team", 3)]),
            },
            organizations: OrgStats {
                total: 2,
                paying: 1,
                paid_seats: 5,
                by_plan: map(&[("free", 1), ("team", 1)]),
                by_subscription_status: map(&[("none", 1), ("active", 1)]),
            },
            vaults: VaultStats {
                total: 7,
                versions: 30,
            },
        };
        let text = render(&s);
        assert!(text.starts_with("evnx-server stats (2026-12-11 02:30 UTC)\n"));
        assert!(text.contains("own plan      free 10 · team 1 · enterprise 0\n"));
        assert!(text.contains("effective     free 8 · team 3 · enterprise 0  ("));
        assert!(text.contains("live 2  paying 1  paid seats 5\n"));
        assert!(text.contains(
            "subscription  none 1 · trialing 0 · active 1 · past_due 0 · paused 0 · canceled 0\n"
        ));
        assert!(text.contains("Vaults          live 7  versions 30\n"));

        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["users"]["by_effective_plan"]["team"], 3);
        assert_eq!(json["organizations"]["paying"], 1);
    }
}
