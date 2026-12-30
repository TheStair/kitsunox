"""Discord run updates: embeds that are brief, inert for untrusted names, within Discord's
limits, and never leaking the webhook URL."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from conftest import make_report as report
from conftest import report_entry as entry
from conftest import run_manifest as manifest
from kitsunox import notify
from kitsunox.core.models import Severity
from kitsunox.notify import (
    GREEN,
    MAX_MESSAGE,
    RED,
    Message,
    NotifyError,
    NotifyState,
    Tick,
    TickRecord,
    append_tick,
    crash_due,
    disk_alert_due,
    embed_chars,
    escape,
    is_webhook,
    killed_tick,
    mark_started,
    missed_ticks,
    post_update,
    read_ticks,
    render_crash,
    render_daily,
    render_disk,
    render_stopped,
    render_tick,
    send,
    summary_due,
)
from kitsunox.reporting.items import reported
from kitsunox.reporting.queue import Queue
from kitsunox.util.disk import GIB

T0 = datetime(2026, 10, 29, 21, 5, tzinfo=UTC)
MARKER = "fakeWebhookPart_-x"
URL = f"https://discord.com/api/webhooks/123456789012345678/{MARKER}"


def lines(message: Message) -> list[str]:
    """A message as text, one line per title, description line, field line and footer."""
    out: list[str] = []
    for embed in message:
        out.append(f"# {embed['title']}")
        out += str(embed.get("description", "")).splitlines()
        for field in embed.get("fields", []):  # type: ignore[attr-defined]
            out += [f"{field['name']}: {v}" for v in str(field["value"]).splitlines()]
        if "footer" in embed:
            out.append(f"-- {embed['footer']['text']}")  # type: ignore[index]
    return out


def test_a_tick_of_several_runs_counts_them_all() -> None:
    """The feed held more than a run takes (decision 0054)."""
    runs = tuple(
        manifest(run_id=f"20261029T21050{i}Z-npm", change_count=1000 * i, transient_skipped=i)
        for i in (1, 2, 3)
    )
    tick = Tick(manifest=runs[-1], runs=runs)
    record = notify.tick_record(tick, started=T0, elapsed=timedelta(hours=3))
    assert (record.run_id, record.versions) == (runs[-1].run_id, 6000)
    assert (record.transient_skipped, record.chained) == (6, True)
    text = "\n".join(lines(render_tick(tick, started=T0, elapsed=timedelta(hours=3))))
    assert "3,000 versions (after 2 earlier runs of this tick, with 3,000)" in text
    assert "6 skipped on the network" in text


def test_tick_update_is_brief_and_groups_releases_into_review_items() -> None:
    run = manifest()
    current = report(
        run.run_id,
        entry(1, "evil-pkg", "1.0.3", 14, Severity.HIGH),
        entry(2, "lightdash-cli", "0.2", 9, Severity.MEDIUM),
        entry(3, "lightdash-cli", "0.1", 11, Severity.HIGH),
        entry(4, "evil-pkg", "1.0.2", 6, Severity.MEDIUM),
    )
    caught_up = report("20261029T200500Z-npm", entry(1, "x", "1", 7, Severity.MEDIUM))
    tick = Tick(manifest=run, reports=(caught_up, current), failed=("prune",))
    message = render_tick(tick, started=T0, elapsed=timedelta(minutes=42))
    assert lines(message) == [
        "# 🦊 Kitsunox tick · 2026-10-29 21:05 UTC · 42 min",
        "Run `20261029T210500Z-npm`: 4,812 versions",
        "**2 review items (4 releases)** to review.",
        "🔴 HIGH: 2",  # items by their highest severity
        r"Top review items: 🔴 **evil\-pkg** · score 14, HIGH, 2 releases",
        r"Top review items: 🔴 **lightdash\-cli** · score 11, HIGH, 2 releases",
        "Caught up: `20261029T200500Z-npm`: 1 review item (1 release)",
        "⚠️ Failed: prune",
        "-- Details: data/logs/collect.log, or journalctl -u kitsunox-collect",
    ]
    assert message[0]["color"] != GREEN  # a failed step


def test_offline_unchained_and_failed_stages_are_said_plainly() -> None:
    offline = render_tick(Tick(manifest=None), started=T0, elapsed=timedelta(hours=3))
    assert "3.0 h" in str(offline[0]["title"]) and "nothing written" in str(offline)
    gap = render_tick(
        Tick(manifest=manifest(chained_from=None, transient_skipped=12), failed=("stages",)),
        started=T0,
        elapsed=timedelta(minutes=5),
    )
    assert gap[0]["color"] == RED
    text = "\n".join(lines(gap))
    assert "NOT chained" in text
    assert "12 skipped on the network" in text
    assert "No report this tick (a stage failed or was left to the next tick" in text
    uncompared = report(
        manifest().run_id,
        correlation={"repo_network": {"still_failing": 7, "retry_skipped": "outage"}},
    )
    shown = lines(
        render_tick(
            Tick(manifest=manifest(), reports=(uncompared,)), started=T0, elapsed=timedelta(0)
        )
    )
    assert shown[2:4] == [
        "**0 review items (0 releases)** to review.",
        "7 not compared with their repo (network, outage).",
    ]
    both = report(
        manifest().run_id,
        correlation={
            "repo_network": {"still_failing": 1},
            "dependency_lookups": {"still_failing": 3, "retry_skipped": None},
        },
    )
    shown = lines(
        render_tick(Tick(manifest=manifest(), reports=(both,)), started=T0, elapsed=timedelta(0))
    )
    assert shown[3:5] == [
        "1 not compared with their repo (network).",
        "3 dependency lookups failed (network).",
    ]


@pytest.mark.parametrize(
    "name",
    [
        "@everyone",
        "<@123456789>",
        "[click](https://evil.example/x)",
        "`code` **bold** ||spoiler||",
        "a‮evil\nline\x00",
        "https://evil.example",
        ":joy:",
    ],
)
def test_untrusted_names_are_inert(name: str) -> None:
    out = escape(name)
    assert "\n" not in out and "‮" not in out and "\x00" not in out
    # Every markdown, mention and link character is escaped.
    for char in "@<[]()`*|:":
        assert char not in out.replace(f"\\{char}", "")


def test_long_updates_fit_in_one_message() -> None:
    run = manifest()
    entries = [entry(i, "@" * 300 + str(i), "1", 100 - i, Severity.HIGH) for i in range(1, 50)]
    failed = tuple(f"stages (catch-up 2026102{i}T000000Z-npm from Stage 1)" for i in range(60))
    caught_up = tuple(report(f"2026102{i}T000000Z-npm") for i in range(80))
    message = render_tick(
        Tick(manifest=run, reports=(*caught_up, report(run.run_id, *entries)), failed=failed),
        started=T0,
        elapsed=timedelta(minutes=1),
    )
    assert embed_chars(message) <= MAX_MESSAGE
    for field in message[0]["fields"]:  # type: ignore[attr-defined]
        assert len(field["value"]) <= 1024
    text = lines(message)
    assert any(line.startswith("⚠️ Failed: … and ") for line in text)
    assert any(line.startswith("Caught up: … and ") for line in text)
    ticks = [
        TickRecord(
            started=datetime(2026, 10, 29, h % 24, tzinfo=UTC),
            minutes=1,
            crashed=f"{'E' * 300}{h} at x",
            failed=tuple(f"step {'s' * 50}{h}" for _ in range(3)),
        )
        for h in range(200)
    ]
    daily = render_daily(DAY, ticks, [report("a", *entries)], [], None)
    assert embed_chars(daily) <= MAX_MESSAGE


def test_crash_update_has_no_exception_message() -> None:
    try:
        raise RuntimeError(f"GET {URL} failed")
    except RuntimeError as exc:
        message = render_crash(exc, "collect.py:1 collect", started=T0)
    assert "crashed" in str(message[0]["title"]) and "RuntimeError" in str(
        message[0]["description"]
    )
    assert message[0]["color"] == RED and MARKER not in str(message)


HELLO: Message = [{"title": "hello"}]


def capture(responses: list[httpx.Response]) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return responses.pop(0)

    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def test_send_posts_embeds_with_mentions_off_and_no_content() -> None:
    client, seen = capture([httpx.Response(204)])
    send(URL, [{"title": "hello"}], client=client)
    (request,) = seen
    body = json.loads(request.content)
    assert body == {"embeds": [{"title": "hello"}], "allowed_mentions": {"parse": []}}


def test_send_retries_a_rate_limit_once() -> None:
    client, seen = capture(
        [httpx.Response(429, headers={"retry-after": "120"}), httpx.Response(204)]
    )
    waits: list[float] = []
    send(URL, HELLO, client=client, sleep=waits.append)
    assert len(seen) == 2 and waits == [10.0]  # capped


@pytest.mark.parametrize("value", ["nan", "inf", "-5", "Wed, 21 Oct 2026 07:28:00 GMT"])
def test_odd_retry_after_values_still_retry(value: str) -> None:
    client, seen = capture(
        [httpx.Response(503, headers={"retry-after": value}), httpx.Response(204)]
    )
    waits: list[float] = []
    send(URL, HELLO, client=client, sleep=waits.append)
    assert len(seen) == 2 and len(waits) == 1 and 0.0 <= waits[0] <= 10.0


def test_failures_never_include_the_url() -> None:
    client, _ = capture([httpx.Response(404)])
    with pytest.raises(NotifyError) as info:
        send(URL, HELLO, client=client)
    assert str(info.value) == "HTTP 404" and MARKER not in str(info.value)

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    log: list[str] = []
    post_update(URL, HELLO, log.append, client=httpx.Client(transport=httpx.MockTransport(refuse)))
    assert log == ["notify: FAILED (ConnectError)"]


def test_only_discord_webhooks_are_posted_to() -> None:
    assert is_webhook(URL)
    assert not is_webhook("http://discord.com/api/webhooks/1/abc")
    assert not is_webhook("https://discord.com.evil.example/api/webhooks/1/abc")
    assert not is_webhook(URL + "/../x")
    client, seen = capture([])
    log: list[str] = []
    post_update("https://evil.example/hook", HELLO, log.append, client=client)
    assert seen == [] and log == [
        "notify: FAILED (KITSUNOX_DISCORD_WEBHOOK is not a Discord webhook URL)"
    ]


def test_no_webhook_means_no_post() -> None:
    client, seen = capture([])
    log: list[str] = []
    post_update(None, HELLO, log.append, client=client)
    assert seen == [] and log == []


DAY = T0.date()


def ticks_of_a_day() -> list[TickRecord]:
    at = datetime(2026, 10, 29, 1, tzinfo=UTC)
    return [
        TickRecord(
            started=at, minutes=40, run_id="a", versions=20000, chained=True, reports=("a",)
        ),
        TickRecord(
            started=at + timedelta(hours=1),
            minutes=9,
            run_id="b",
            versions=5000,
            chained=False,
            transient_skipped=3,
            reports=("b",),
            failed=("prune",),
        ),
        TickRecord(started=at + timedelta(hours=2), minutes=1, crashed="ValueError at x.py:1"),
        TickRecord(started=at + timedelta(hours=3), minutes=0),  # offline
        TickRecord(
            started=at - timedelta(minutes=90), minutes=9, run_id="z", versions=7
        ),  # day before (and no tick missed in between)
    ]


def test_the_daily_summary_counts_a_version_two_runs_reported_once() -> None:
    a = report(
        "a",
        entry(1, "evil-pkg", "1.0.3", 14, Severity.HIGH),
        entry(2, "lightdash-cli", "0.2", 9, Severity.MEDIUM),
    )
    b = report(
        "b",
        entry(1, "evil-pkg", "1.0.3", 16, Severity.HIGH),  # the 15-min overlap
        entry(2, "lightdash-cli", "0.3", 7, Severity.MEDIUM),
    )
    message = render_daily(DAY, ticks_of_a_day(), [a, b])
    assert [e["title"] for e in message] == [
        "🦊 Kitsunox daily summary · Thu 29 Oct 2026",
        "Flagged that day",
        "Needs attention",
    ]
    assert message[0]["color"] == RED and message[2]["color"] == RED
    assert lines(message) == [
        "# 🦊 Kitsunox daily summary · Thu 29 Oct 2026",
        "UTC day **2026-10-29**",
        "🛑 **Collection had a problem**: see *Needs attention* below.",
        "Ticks: 4",
        "Runs: 2",
        "Versions checked: 25,000",
        "# Flagged that day",
        "**2 review items (3 releases)**, in 2 packages.",
        "🔴 HIGH: 1",
        "🟠 MEDIUM: 1",
        r"Top review items: 🔴 **evil\-pkg** · score 16, HIGH",
        r"Top review items: 🟠 **lightdash\-cli** · score 9, MEDIUM, 2 releases",
        "# Needs attention",
        r"🛑 1 crashed: ValueError at x\.py\:1 x1",
        "🛑 Coverage gap: **1 run not chained** on to the run before: releases between them "
        "were not checked.",
        "⚠️ 1 with failed steps: prune x1",
        "⚠️ Offline: 1 tick: registry offline or an outage, nothing written (the next tick "
        "catches up).",
        "⚠️ Network skips: 3 packages skipped on the network (retried the next tick).",
        "-- Details: data/logs/collect.log, or journalctl -u kitsunox-collect",
    ]
    quiet = render_daily(DAY, ticks_of_a_day()[:1], [])
    assert len(quiet) == 1 and quiet[0]["color"] == GREEN
    assert lines(quiet)[1:] == [
        "UTC day **2026-10-29**",
        "✅ Every tick ran, and every run chained on to the one before.",
        "Ticks: 1",
        "Runs: 1",
        "Versions checked: 20,000",
    ]


def test_the_interval_is_written_only_when_it_is_not_the_default(tmp_path: Path) -> None:
    # An hourly tick log stays readable by code from before the field (`update.sh` rolls a bad
    # build back; its strict records would skip every line with an unknown field).
    at = datetime(2026, 10, 29, 1, tzinfo=UTC)
    append_tick(tmp_path, TickRecord(started=at, minutes=1))
    append_tick(tmp_path, TickRecord(started=at, minutes=1, interval_minutes=120))
    hourly, longer = (tmp_path / notify.TICKS_FILE).read_text().splitlines()
    assert "interval_minutes" not in hourly and '"interval_minutes":120' in longer
    assert [t.interval_minutes for t in read_ticks(tmp_path)] == [60, 120]


def test_missed_ticks_are_gaps_in_the_tick_log() -> None:
    # A tick that never recorded anything (the unit failed before collect ran, the machine was
    # down, a tick killed at MemoryMax) is noticed by the gap it leaves, webhook or not.
    at = datetime(2026, 10, 29, 1, tzinfo=UTC)
    ticks = [
        TickRecord(started=at - timedelta(hours=3), minutes=10),  # 22:00 the day before
        TickRecord(started=at, minutes=20),
        TickRecord(started=at + timedelta(hours=1), minutes=20),
        TickRecord(started=at + timedelta(hours=5), minutes=20),  # 02:20 to 06:00: missed
    ]
    midnight = datetime(2026, 10, 29, tzinfo=UTC)
    day = (midnight, midnight + timedelta(days=1))
    assert missed_ticks(ticks, *day) == [
        (midnight, at),  # 22:10 to 01:00, cut to the day
        (at + timedelta(hours=1, minutes=20), at + timedelta(hours=5)),
    ]
    later = at + timedelta(hours=9)
    assert missed_ticks(ticks, *day, until=later)[-1] == (
        at + timedelta(hours=5, minutes=20),
        later,
    )
    assert missed_ticks(ticks[1:3], *day) == []  # an hourly rhythm misses nothing
    # A longer schedule (`--interval-minutes 120`, recorded with each tick): gaps of up to
    # its interval are its rhythm, not missed ticks; judged by the tick before the gap.
    two_hourly = [
        TickRecord(started=at + timedelta(hours=h), minutes=20, interval_minutes=120)
        for h in (0, 2, 4, 9)
    ]
    assert missed_ticks(two_hourly[:3], *day) == []
    assert missed_ticks(
        [t.model_copy(update={"interval_minutes": 60}) for t in two_hourly[:3]], *day
    )
    assert missed_ticks(two_hourly, *day) == [
        (at + timedelta(hours=4, minutes=20), at + timedelta(hours=9))
    ]
    assert missed_ticks(two_hourly[:3], *day, until=at + timedelta(hours=6, minutes=50)) == []
    message = render_daily(DAY, ticks, [])
    assert message[0]["color"] == RED
    assert any(
        line.startswith(
            "🛑 Missed ticks: **No tick for 4.7 hours** (gaps: 00:00-01:00, 02:20-06:00 UTC): "
            "the machine was down"
        )
        for line in lines(message)
    )


def test_the_tick_log_keeps_the_last_two_weeks_and_skips_damage(tmp_path: Path) -> None:
    for i in range(notify.MAX_TICK_LINES + 5):
        append_tick(tmp_path, TickRecord(started=T0 + timedelta(hours=i), minutes=1))
    with (tmp_path / notify.TICKS_FILE).open("ab") as handle:
        handle.write(b"{not json\n")
    records = read_ticks(tmp_path)
    assert len(records) == notify.MAX_TICK_LINES
    assert records[0].started == T0 + timedelta(hours=5)
    assert read_ticks(tmp_path / "absent") == []


def test_a_summary_is_due_once_a_day_and_a_crash_post_once_a_day() -> None:
    ticks = ticks_of_a_day()
    now = datetime(2026, 10, 30, 0, 30, tzinfo=UTC)
    assert summary_due(NotifyState(), ticks, now) == DAY
    assert summary_due(NotifyState(daily_posted=DAY), ticks, now) is None
    assert summary_due(NotifyState(), ticks, now + timedelta(days=2)) is None  # no ticks then
    assert crash_due(NotifyState(), now)
    assert not crash_due(NotifyState(crash_posted=now - timedelta(hours=23)), now)
    assert crash_due(NotifyState(crash_posted=now - timedelta(days=1)), now)


def test_the_daily_summary_carries_the_verdict_tally() -> None:
    from kitsunox.reporting.verdicts import verdict_record

    a = report("a", entry(1, "evil-pkg", "1.0.3", 14, Severity.HIGH))
    at = datetime(2026, 10, 29, 12, tzinfo=UTC)
    earlier = verdict_record(a, a.entries[0], "malicious", by="owner", at=at - timedelta(days=2))
    benign = verdict_record(a, a.entries[0], "benign", by="owner", at=at)
    other = earlier.model_copy(update={"name": "other", "at": at})
    review = render_daily(DAY, ticks_of_a_day(), [a], [earlier, other])[2]
    assert review["title"] == "Review"
    assert lines([review])[1:5] == [
        "☠️ Malicious: **2**",
        "☠️ Malicious: +1 that day",
        "✅ Benign: **0**",
        "✅ Benign: +0 that day",
    ]
    flipped = lines(render_daily(DAY, ticks_of_a_day(), [a], [earlier, benign]))
    assert "☠️ Malicious: **0**" in flipped and "✅ Benign: +1 that day" in flipped
    assert not any("Unwanted" in line for line in flipped)  # retired (decision 0031)
    # A legacy unwanted record counts as benign, that day too.
    legacy = benign.model_copy(update={"verdict": "unwanted"})
    old = lines(render_daily(DAY, ticks_of_a_day(), [a], [earlier, legacy]))
    assert "✅ Benign: **1**" in old and "✅ Benign: +1 that day" in old
    probe = other.model_copy(update={"tags": ("probe",)})
    tagged = lines(render_daily(DAY, ticks_of_a_day(), [a], [earlier, probe]))
    assert "☠️ Malicious: +1 that day, research probes 1" in tagged


def test_the_daily_summary_shows_the_queue_as_it_is_now() -> None:
    queue = Queue(
        ecosystem="npm",
        as_of=T0,
        since=T0 - timedelta(days=7),
        runs=(),
        skipped=(),
        items=420,
        packages=398,
        versions=529,
        by_severity={"medium": 289, "high": 131},
        entries=(),
    )
    review = render_daily(DAY, ticks_of_a_day()[:1], [], [], queue)[1]
    assert lines([review]) == [
        "# Review",
        "📥 **420 review items awaiting a verdict** (398 packages, 529 versions)",
        "by their highest severity: 🔴 131 HIGH · 🟠 289 MEDIUM",
    ]


def test_disk_space_is_in_the_daily_summary_and_a_low_disk_is_a_problem() -> None:
    at = datetime(2026, 10, 29, 1, tzinfo=UTC)
    ticks = [
        TickRecord(started=at, minutes=5, run_id="a", disk_free_gb=80.0, disk_lowest_gb=61.5),
        TickRecord(
            started=at + timedelta(hours=1),
            minutes=5,
            run_id="b",
            disk_free_gb=30.2,
            disk_lowest_gb=12.0,
            disk_low=True,
        ),
    ]
    message = render_daily(DAY, ticks, [])
    text = lines(message)
    assert "Disk free: 30.2 GB (lowest 12.0)" in text
    assert message[0]["color"] == RED
    assert any(
        line.startswith("🛑 Disk space: **1 tick skipped work** for lack of space (lowest 12.0 GB")
        for line in text
    ), text
    assert "Disk free: 30.2 GB (lowest 12.0)" not in lines(render_daily(DAY, [], []))


def test_a_low_disk_alert_says_how_much_is_left_and_posts_every_six_hours() -> None:
    tick = Tick(manifest=None, disk_free=21 * GIB, disk_lowest=9 * GIB, disk_low=True)
    (embed,) = render_disk(tick, started=T0)
    assert embed["color"] == RED and "**9.0 GB free** at worst, 21.0 GB at the end" in str(
        embed["description"]
    )
    record = notify.tick_record(tick, started=T0, elapsed=timedelta(minutes=1))
    assert (record.disk_free_gb, record.disk_lowest_gb, record.disk_low) == (21.0, 9.0, True)
    now = T0 + timedelta(hours=1)
    assert disk_alert_due(NotifyState(), now)
    assert not disk_alert_due(NotifyState(disk_posted=now - timedelta(hours=5)), now)
    assert disk_alert_due(NotifyState(disk_posted=now - timedelta(hours=6)), now)
    shown = lines(render_tick(tick, started=T0, elapsed=timedelta(minutes=1)))
    assert "Disk free: 21.0 GB" in shown and any("Disk low" in line for line in shown)


def test_the_daily_summary_has_one_live_eval_line() -> None:
    from kitsunox.evaluation.live import LogLine

    live = LogLine(
        built_at=T0,
        dataset="live-20261124T000000Z",
        dataset_sha256="0",
        label_set="20261124T000000Z",
        versions=500_000,
        malicious=190,
        reported_malicious=52,
        recall=52 / 190,
        precision=0.03,
        newly_labeled=4,
        newly_reported=1,
        sample_unreviewed=3,
    )
    review = render_daily(DAY, ticks_of_a_day()[:1], [], [], None, live)[1]
    assert lines([review])[1] == (
        "🧪 Live eval (labels 20261124T000000Z): 52 / 190 flag-worthy reported (27%); "
        "+4 newly labeled, 1 reported; review sample: 3 to review"
    )
    unknown = live.model_copy(update={"recall": None})
    assert "flag-worthy reported;" in lines(render_daily(DAY, [], [], [], None, unknown))[-1]
    strict = live.model_copy(update={"strict_malicious": 150, "strict_reported": 40})
    assert (
        "52 / 190 flag-worthy reported (27%; malicious only 40 / 150);"
        in (lines(render_daily(DAY, [], [], [], None, strict))[-1])
    )
    # Since decision 0031 the headline is strict truth: malicious only, said once.
    now = strict.model_copy(
        update={"headline": "strict", "malicious": 150, "reported_malicious": 40, "recall": 0.27}
    )
    assert lines(render_daily(DAY, [], [], [], None, now))[-1] == (
        "🧪 Live eval (labels 20261124T000000Z): 40 / 150 malicious reported (27%); "
        "+4 newly labeled, 1 reported; review sample: 3 to review"
    )


def test_a_shadow_mode_gate_loss_counts_in_items_severity_top_items_and_colour() -> None:
    """Ultrareview of #7, finding 10: a report shadow mode made that enforce's gates would
    drop (`via` audit, no audit draw) is a review item like any other (severity count, top
    items, the embed's colour) and is said to be a gate loss, not an audit draw."""
    run = manifest()
    current = report(
        run.run_id,
        entry(1, "evil-pkg", "1.0.3", 14, Severity.HIGH).model_copy(update={"via": "audit"}),
        entry(2, "drawn", "0.1", 3, Severity.MEDIUM).model_copy(
            update={"via": "audit", "entered": "audit"}
        ),
        correlation={"funnel": {"mode": "shadow"}},
    )
    shown = lines(
        render_tick(Tick(manifest=run, reports=(current,)), started=T0, elapsed=timedelta(0))
    )
    assert "**1 review item (1 release, 1 shadow gate loss, 1 audit-only)** to review." in shown
    assert "🔴 HIGH: 1" in shown
    assert r"Top review items: 🔴 **evil\-pkg** · score 14, HIGH" in shown
    flagged = notify._flagged("Flagged that day", reported([current]))
    assert flagged["color"] == notify.SEVERITY_COLOUR[Severity.HIGH]


def test_a_stopped_stage_says_whether_it_is_tried_again() -> None:
    stopped = ("StalledError in stages (catch-up r1 from Stage 4)",)
    retried = str(render_stopped(Tick(manifest=manifest(), stopped=stopped), started=T0))
    assert "tried again" in retried and "given up" not in retried
    lost = Tick(manifest=manifest(), stopped=stopped, given_up=("20261227T043947Z-npm",))
    text = str(render_stopped(lost, started=T0))
    assert "given up" in text and "20261227T043947Z" in text and "tried again" not in text
    # The other way to lose a run. A stopped Stage 4 has its Stage 2 done.
    assert "72 hours" in text and "6 days" in text and "6 days" in retried


def test_a_stopped_ingest_says_the_tick_ended_there() -> None:
    """No run exists to be tried again, and no stage or catch-up ran after it."""
    ended = Tick(manifest=None, failed=("ingest",), stopped=("StalledError in ingest",))
    text = str(render_stopped(ended, started=T0))
    assert "StalledError in ingest" in text and "The tick ended there" in text
    assert "rest of the tick ran" not in text and "tried again" not in text


def test_a_killed_tick_is_the_one_that_never_recorded(tmp_path: Path) -> None:
    assert killed_tick(tmp_path) is None  # no tick was ever marked
    mark_started(tmp_path, T0, 30)
    dead = killed_tick(tmp_path)
    assert dead is not None and dead.started == T0 and dead.interval_minutes == 30
    append_tick(tmp_path, TickRecord(started=T0, minutes=3))
    assert killed_tick(tmp_path) is None  # it recorded itself
    mark_started(tmp_path, T0 + timedelta(hours=1), 60)
    later = TickRecord(started=T0 + timedelta(hours=2), minutes=3)
    append_tick(tmp_path, later)  # code from before the marker ran since: nothing to say now
    assert killed_tick(tmp_path) is None
    (tmp_path / "tick-started.json").write_bytes(b"{")
    assert killed_tick(tmp_path) is None
