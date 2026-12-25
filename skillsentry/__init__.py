"""SkillSentry — verified remediation layer over the SkillScan engine.

SkillScan checks; SkillSentry fixes (mechanically, provably), re-proves,
pins, and watches. The scanner is an external engine, consumed unchanged
via its CLI/JSON output — never vendored, never patched, never replaced
by a home-grown fallback.
"""

__version__ = "0.2.3"

# The one engine this build is written and proven against (red-team
# RT-V6: "the unchanged scanner" must name a version). Proofs, pins and
# badges are bound to this version; a different engine version is a
# failed run, not a silent substitution.
ENGINE_NAME = "SkillScan"
ENGINE_VERSION = "0.10.8"
ENGINE_RULES = 81
