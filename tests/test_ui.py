"""
Timing estimates and presentation components.

The timing tests matter because the estimate is shown to a person before they
commit to waiting. An estimate that undershoots makes a working run feel broken,
so the rule enforced here is that it errs high.
"""

import pytest

import ui
from agents import comparison, scoring, timing


class TestEstimate:

    def test_counts_unique_cves_not_findings(self, finding_factory):
        findings = [
            finding_factory(cve_id="CVE-2021-1", host="10.0.0.1"),
            finding_factory(cve_id="CVE-2021-1", host="10.0.0.2"),  # same CVE
            finding_factory(cve_id="CVE-2021-2", host="10.0.0.3"),
        ]
        assert timing.estimate(findings)["total"] == 2

    def test_ignores_findings_without_a_cve(self, finding_factory):
        findings = [
            finding_factory(cve_id=None, name="Self-signed cert"),
            finding_factory(cve_id="CVE-2021-1"),
        ]
        assert timing.estimate(findings)["total"] == 1

    def test_empty_input(self):
        est = timing.estimate([])
        assert est["total"] == 0
        assert est["uncached"] == 0

    def test_cached_and_uncached_sum_to_total(self, finding_factory):
        findings = [finding_factory(cve_id=f"CVE-2021-{i}") for i in range(5)]
        est = timing.estimate(findings)
        assert est["cached"] + est["uncached"] == est["total"]

    def test_estimate_grows_with_uncached_count(self, finding_factory):
        few = timing.estimate([finding_factory(cve_id=f"CVE-9000-{i}")
                               for i in range(2)])
        many = timing.estimate([finding_factory(cve_id=f"CVE-9000-{i}")
                                for i in range(20)])
        assert many["seconds"] > few["seconds"]

    @pytest.mark.parametrize("seconds,fragment", [
        (5, "few seconds"),
        (40, "seconds"),
        (65, "seconds"),
        (95, "minute"),
        (300, "minutes"),
    ])
    def test_phrase_reads_naturally(self, seconds, fragment):
        assert fragment in timing._phrase(seconds)

    def test_phrase_never_says_zero(self):
        assert "0 seconds" not in timing._phrase(3)


class TestNarrative:

    def test_mentions_exploited_count_when_present(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id="CVE-1", cvss_score=9.0,
                            epss_probability=0.9, in_kev=True),
            finding_factory(cve_id="CVE-2", cvss_score=5.0,
                            epss_probability=0.01, in_kev=False),
        ])
        from agents import reporting
        text = ui.run_narrative(
            reporting.summary_counts(findings),
            comparison.compare_rankings(findings)["stats"])
        assert "exploited in the wild" in text

    def test_states_agreement_when_nothing_moved(self, finding_factory):
        findings = scoring.score_all([
            finding_factory(cve_id=f"CVE-{i}", host=f"10.0.0.{i}",
                            cvss_score=10.0 - i, epss_probability=0.9 - i * 0.1)
            for i in range(4)
        ])
        from agents import reporting
        text = ui.run_narrative(
            reporting.summary_counts(findings),
            comparison.compare_rankings(findings)["stats"])
        assert "agree" in text


class TestComponents:

    def test_stylesheet_defines_every_token(self):
        css = ui.stylesheet()
        for token in (ui.BONE, ui.INK, ui.IMMEDIATE, ui.URGENT,
                      ui.DELAYED, ui.MINOR):
            assert token in css

    def test_stylesheet_respects_reduced_motion(self):
        assert "prefers-reduced-motion" in ui.stylesheet()

    def test_tag_matches_priority(self):
        assert 'class="vt-tag critical"' in ui.tag("critical")
        assert 'class="vt-tag low"' in ui.tag("LOW")

    def test_vitals_flags_exploited_count(self):
        flagged = ui.vitals({"total": 10, "in_kev": 3})
        assert "flag" in flagged
        assert "flag" not in ui.vitals({"total": 10, "in_kev": 0})

    def test_ticket_header_handles_missing_data(self):
        html = ui.ticket_header({"score": 55.0, "cvss": None,
                                 "epss": None, "in_kev": False})
        assert "—" in html
        assert "None" not in html

    def test_ticket_header_flags_kev(self):
        assert "flag" in ui.ticket_header(
            {"score": 90.0, "cvss": 9.8, "epss": 0.9, "in_kev": True})

    def test_feed_cards_name_all_three_feeds(self):
        html = ui.feed_cards()
        for feed in ("NVD", "EPSS", "CISA KEV"):
            assert feed in html

    def test_empty_state_gives_direction(self):
        """An empty screen should point somewhere, not just report emptiness."""
        html = ui.empty_state("Nothing here", "Run a scan and this fills in.")
        assert "Run a scan" in html


class TestMarkdownSafety:
    """
    Streamlit renders markdown, and markdown ends a raw HTML block at the first
    blank line. A blank line inside a <style> tag dumps the rest of the CSS onto
    the page as visible text. This happened once; these stop it happening again.
    """

    @pytest.mark.parametrize("name", [
        "stylesheet", "masthead", "feed_cards", "ladder_legend",
    ])
    def test_no_blank_lines_in_static_components(self, name):
        markup = getattr(ui, name)()
        assert not any(not line.strip() for line in markup.splitlines()), (
            f"ui.{name}() contains a blank line — Streamlit will render "
            f"everything after it as literal text"
        )

    def test_no_blank_lines_in_dynamic_components(self):
        outputs = [
            ui.vitals({"total": 10, "unique_cves": 4, "hosts": 2,
                       "critical": 1, "in_kev": 3}),
            ui.ticket_header({"score": 90.0, "cvss": 9.8,
                              "epss": 0.9, "in_kev": True}),
            ui.empty_state("Title", "Body text."),
            ui.tag("critical"),
        ]
        for markup in outputs:
            assert not any(not line.strip() for line in markup.splitlines())

    def test_html_helper_strips_blank_lines(self):
        assert ui.html("<div>\n\n  <span>x</span>\n\n</div>") == \
            "<div>\n  <span>x</span>\n</div>"

    def test_stylesheet_is_a_single_html_element(self):
        """
        Only a <style> block. A sibling <link> is a second top-level element and
        Streamlit is inconsistent about passing those through.
        """
        css = ui.stylesheet().strip()
        assert css.startswith("<style>")
        assert css.endswith("</style>")
        assert "<link" not in css

    def test_fonts_are_imported_inside_the_stylesheet(self):
        assert "@import url(" in ui.stylesheet()
        assert "IBM+Plex" in ui.stylesheet()

    def test_does_not_target_streamlit_generated_classes(self):
        """
        [class*="st-"] also matches Streamlit's icon spans. Those draw glyphs via
        font ligatures, so forcing a text face onto them breaks the ligature and
        prints the raw word — "upload", "keyboard_arrow_right" — over the label.
        """
        import re
        css = re.sub(r"/\*.*?\*/", "", ui.stylesheet(), flags=re.S)
        assert '[class*="st-"]' not in css

    def test_icon_font_is_restored(self):
        css = ui.stylesheet()
        assert "Material Symbols Rounded" in css
        assert '[data-testid="stIconMaterial"]' in css

    def test_icon_rule_neutralises_inherited_text_styling(self):
        """
        Uppercasing or letter-spacing an icon span also breaks the ligature, so
        the icon rule has to reset both.
        """
        css = ui.stylesheet()
        icon_block = css[css.index('[data-testid="stIconMaterial"]'):]
        icon_block = icon_block[:icon_block.index("}")]
        assert "text-transform: none !important" in icon_block
        assert "letter-spacing: normal !important" in icon_block

    def test_no_container_class_sets_the_text_font(self):
        """
        Setting font-family on a container like .stFileUploader propagates to the
        icon span inside it, which breaks the ligature just as surely as
        targeting the icon directly.
        """
        import re
        css = re.sub(r"/\*.*?\*/", "", ui.stylesheet(), flags=re.S)
        containers = [".stFileUploader", ".stCheckbox", ".stSelectbox",
                      ".stExpander", ".stApp"]
        for rule in re.findall(r"([^{}]+)\{([^}]*)\}", css):
            selector, body = rule
            if "font-family" not in body:
                continue
            if "Material" in body:      # the icon restore rule is the exception
                continue
            for c in containers:
                assert c not in selector, (
                    f"{c} sets a text font-family; its icon descendants will "
                    f"inherit it and render as literal words"
                )

    def test_build_stamp_exists(self):
        assert ui.BUILD
        assert ui.BUILD[0].isdigit()


class TestSeedCache:
    """The seed cache is what makes a deployed demo instant on first visit."""

    def test_load_cache_falls_back_to_seed(self, tmp_path, monkeypatch):
        from agents import enrichment

        seed_dir = tmp_path / "seed"
        seed_dir.mkdir()
        (seed_dir / "nvd.json").write_text('{"CVE-2021-44228": {"cvss": 10.0}}')
        monkeypatch.setattr(enrichment, "SEED_DIR", seed_dir)

        missing = tmp_path / "cache" / "nvd.json"
        loaded = enrichment._load_cache(missing)

        assert loaded["CVE-2021-44228"]["cvss"] == 10.0

    def test_live_cache_wins_over_seed(self, tmp_path, monkeypatch):
        from agents import enrichment

        seed_dir = tmp_path / "seed"
        seed_dir.mkdir()
        (seed_dir / "nvd.json").write_text('{"CVE-1": {"cvss": 1.0}}')
        monkeypatch.setattr(enrichment, "SEED_DIR", seed_dir)

        live = tmp_path / "nvd.json"
        live.write_text('{"CVE-1": {"cvss": 9.9}}')

        assert enrichment._load_cache(live)["CVE-1"]["cvss"] == 9.9

    def test_returns_empty_when_neither_exists(self, tmp_path, monkeypatch):
        from agents import enrichment
        monkeypatch.setattr(enrichment, "SEED_DIR", tmp_path / "nope")
        assert enrichment._load_cache(tmp_path / "also-nope.json") == {}

    def test_corrupt_live_cache_falls_through_to_seed(self, tmp_path, monkeypatch):
        from agents import enrichment

        seed_dir = tmp_path / "seed"
        seed_dir.mkdir()
        (seed_dir / "nvd.json").write_text('{"CVE-1": {"cvss": 5.0}}')
        monkeypatch.setattr(enrichment, "SEED_DIR", seed_dir)

        live = tmp_path / "nvd.json"
        live.write_text("{ this is not json")

        assert enrichment._load_cache(live)["CVE-1"]["cvss"] == 5.0
