rule VANTAGE_Simulation_Marker
{
    meta:
        description = "Harmless marker for the VANTAGE YARA triage exercise"
        author = "VANTAGE Detection Engineering"
        date = "2026-12-11"
        reference = "docs/exercises/03-yara-triage.md"
    strings:
        $marker = "VANTAGE-SYNTHETIC-YARA-EXERCISE" ascii wide
    condition:
        $marker
}
