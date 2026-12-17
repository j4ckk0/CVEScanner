package org.jtools.cvescanner.report;

/*-
 * #%L
 * CVEScanner
 * %%
 * Copyright (C) 2026 jtools.org
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * #L%
 */

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.jtools.cvescanner.cvss.Environment;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.i18n.I18nLanguage;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Exploitation;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.IgnoreRule;
import org.jtools.cvescanner.model.IgnoredFinding;
import org.jtools.cvescanner.model.Ignores;
import org.jtools.cvescanner.model.PackageSummary;
import org.jtools.cvescanner.model.ScanMode;
import org.jtools.cvescanner.model.ScanResult;
import org.jtools.cvescanner.model.Unresolved;

/** report.md, in the language chosen: what was scanned and how, the findings by severity, those set aside, the notes. */
final class MarkdownReport {
    private MarkdownReport() {}

    /**
     * Text of a project or a database, as Markdown shows it and nothing more: its punctuation that Markdown or HTML
     * would read escaped, so that an advisory's summary can hold no tag (an image a viewer would fetch), no link, no
     * table cell of its own.
     */
    static String md(String s) {
        if (s == null) return "";
        return MARKDOWN_SPECIAL.matcher(s.replaceAll("\\s+", " ").strip()).replaceAll("\\\\$0");
    }

    private static final Pattern MARKDOWN_SPECIAL = Pattern.compile("[\\\\`*_\\[\\]<>|&!#~]");

    /**
     * The notes' lines on the transitive dependencies: none read (--direct-only), or whether Maven's and Gradle's were
     * followed, from where, and what could not be; a single line when neither was.
     */
    private static void transitiveNotes(StringBuilder sb, ScanResult r, I18nLanguage language) {
        var resolution = r.resolution();
        if (resolution.directOnly()) {
            sb.append(I18n.text(language, "markdown.notes.directOnly")).append('\n');
            return;
        }
        boolean gradle = resolution.gradleCache() != null || resolution.gradleLocked();
        if (resolution.mavenRepository() == null && !gradle) {
            sb.append(I18n.text(language, "markdown.notes.maven")).append('\n');
            return;
        }
        if (resolution.mavenRepository() == null) sb.append(I18n.text(language, "markdown.notes.mavenDeclared")).append('\n');
        else {
            sb.append(I18n.text(language, gradle ? "markdown.notes.mavenTransitiveOnly" : "markdown.notes.mavenTransitive",
                    "`" + code(resolution.mavenRepository().toString().replace('\\', '/')) + "`")).append('\n');
            for (Phrase w : r.facts().mavenUnchecked())
                sb.append("  - ").append(md(w.text(language))).append('\n');
        }
        if (!gradle) return;
        if (resolution.gradleLocked()) sb.append(I18n.text(language, "markdown.notes.gradleLocked")).append('\n');
        if (resolution.gradleCache() != null) {
            sb.append(I18n.text(language, "markdown.notes.gradleTransitive", "`" + code(resolution.gradleCache().toString().replace('\\', '/')) + "`"))
                    .append('\n');
            for (Phrase w : r.facts().gradleUnchecked())
                sb.append("  - ").append(md(w.text(language))).append('\n');
        } else sb.append(I18n.text(language, "markdown.notes.gradleDeclared")).append('\n');   // locked builds, the others declared only
    }

    /** Text of a project or a database in a code span, where HTML is not read: no backquote to end it, no cell's pipe. */
    static String code(String s) {
        if (s == null) return "";
        return s.replaceAll("\\s+", " ").strip().replace('`', '\'').replace("|", "\\|");
    }

    /** A link to an https address made of safe characters only; anything else is said as text, not linked. */
    static String link(String text, String url) {
        return url != null && SAFE_URL.matcher(url).matches() ? "[" + md(text) + "](" + url + ")" : md(text);
    }

    private static final Pattern SAFE_URL = Pattern.compile("https://[A-Za-z0-9._~:/?#@!$&'*+,;=%-]+");

    private static String shorten(String s, int n) {
        s = s.replaceAll("\\s+", " ").strip();
        return s.length() <= n ? s : s.substring(0, n - 1) + "…";
    }

    /** A score as the language writes numbers: 9.8, 9,8. */
    static String scoreText(Double score, String version, I18nLanguage language) {
        return score == null ? "—" : String.format(language.locale(), "%.1f", score) + (version != null ? " (v" + version + ")" : "");
    }

    /** The environment score, with its CVSS 4.0 name: "5.9 (CVSS-BTE)". */
    private static String envScoreText(Finding f, I18nLanguage language) {
        String nomenclature = f.score().envNomenclature();
        return scoreText(f.envScore(), null, language) + (f.envScore() != null && nomenclature != null ? " (" + nomenclature + ")" : "");
    }

    /** A severity in a report's table, in capitals: CRITICAL, CRITIQUE. */
    private static String severity(Severity s, I18nLanguage language) {
        return s.label(language).toUpperCase(language.locale());
    }

    static String of(ScanResult r, Ignores.Split split, List<Phrase> filters, Environment env, boolean preferV4,
                    I18nLanguage language) {
        var findings = split.active();
        var sb = new StringBuilder();
        var counts = Finding.countBySeverity(findings);
        sb.append("# ").append(I18n.text(language, "markdown.title")).append("\n\n");
        sb.append("- **").append(I18n.text(language, "markdown.generated")).append(":** ").append(ScanResult.TIMESTAMP_UTC.format(Instant.now())).append('\n');
        sb.append("- **").append(I18n.text(language, "markdown.scanned")).append(":** `").append(code(r.root().toString())).append("`\n");
        var from = r.imported();
        if (from != null)   // made on another computer: what of it is that scan's, what was checked here
            sb.append("- **").append(I18n.text(language, "markdown.imported")).append(":** ")
                    .append(I18n.text(language, from.rechecked() ? "markdown.imported.rechecked" : "markdown.imported.asScanned",
                            "`" + code(Reports.fileName(from.file())) + "`",
                            from.exportedAt() == null ? "?" : ScanResult.TIMESTAMP_UTC.format(from.exportedAt()),
                            from.version() == null ? "?" : from.version())).append('\n');
        if (r.mode() == ScanMode.INSTALLED)
            sb.append("- **").append(I18n.text(language, "markdown.scanMode")).append(":** ").append(I18n.text(language, "markdown.scanMode.installed")).append('\n');
        r.snapshots().forEach((file, desc) -> sb.append("- **").append(I18n.text(language, "markdown.database")).append(":** `")
                .append(code(file)).append("` (").append(md(desc.text(language))).append(")\n"));
        sb.append("- **").append(I18n.text(language, "markdown.files")).append(":** ").append(r.fileCounts().entrySet().stream()
                .map(e -> I18n.text(language, e.getKey(), e.getValue())).collect(Collectors.joining(", "))).append('\n');
        sb.append("- **").append(I18n.text(language, "markdown.dependencies")).append(":** ")
                .append(I18n.text(language, "markdown.dependencies.count", r.dependencies().size(), r.unresolved().size())).append('\n');
        sb.append("- **").append(I18n.text(language, "markdown.scoring")).append(":** ").append(Reports.scoringText(preferV4, language)).append('\n');
        sb.append("- **").append(I18n.text(language, "markdown.environment")).append(":** ").append(env.describe(language))
                .append(env.active() ? I18n.text(language, "markdown.environment.severity") : "").append('\n');
        sb.append("- **").append(I18n.text(language, "markdown.exploitation")).append(":** ")
                .append(I18n.text(language, r.facts().exploitationData() ? "markdown.exploitation.known" : "markdown.exploitation.unknown"))
                .append('\n');
        if (split.ignores().read())
            sb.append("- **").append(I18n.text(language, "markdown.ignoreFile")).append(":** `").append(code(split.ignores().shown()))
                    .append("` (").append(I18n.text(language, "markdown.ignoreFile.entries", split.ignores().rules().size())).append(")\n");
        if (!split.ignores().vex().isEmpty())
            sb.append("- **").append(I18n.text(language, "markdown.vex")).append(":** ")
                    .append(String.join(", ", split.ignores().vexSources().stream().map(v -> "`" + code(v) + "`").toList()))
                    .append(" (").append(I18n.text(language, "markdown.vex.statements", split.ignores().vex().size())).append(")\n");
        if (!filters.isEmpty()) sb.append("- **").append(I18n.text(language, "markdown.filter")).append(":** ")
                .append(md(String.join("; ", filters.stream().map(f -> f.text(language)).toList()))).append('\n');
        sb.append("\n## ").append(I18n.text(language, "markdown.summary")).append("\n\n").append(I18n.text(language, "markdown.summary.header")).append("\n|---|---|\n");
        for (var s : List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN))
            sb.append("| ").append(severity(s, language)).append(" | ").append(counts.get(s)).append(" |\n");
        var pkgs = PackageSummary.of(findings);
        sb.append("| **").append(I18n.text(language, "markdown.total")).append("** | **").append(findings.size()).append("** ")
                .append(I18n.text(language, "markdown.total.detail", findings.stream().map(Finding::id).distinct().count(), pkgs.size()))
                .append(" |\n\n");
        long exploited = findings.stream().filter(f -> f.exploitation().exploited()).count();
        if (r.facts().exploitationData())
            sb.append(exploited == 0 ? I18n.text(language, "markdown.exploited.none") : I18n.text(language, "markdown.exploited", exploited,
                    findings.stream().filter(f -> f.exploitation().level() == Exploitation.Level.KEV).count())).append("\n\n");

        if (findings.isEmpty()) {
            sb.append(I18n.text(language, "markdown.none")).append("\n\n");
        } else {
            sb.append("## ").append(I18n.text(language, "markdown.packages")).append("\n\n")
                    .append(I18n.text(language, "markdown.packages.intro")).append("\n\n");
            sb.append(I18n.text(language, "markdown.packages.header")).append("\n|---|---|---|---|---|---|---|\n");
            for (var p : pkgs)
                sb.append("| %s | %s | `%s` | %s | %s | %d | %s |\n".formatted(severity(p.worst(), language), md(p.ecosystem().id()), code(p.pkg()),
                        md(p.displayVersion()), md(p.upgradeTo(language)), p.vulnerabilities(), md(p.files())));
            if (findings.stream().anyMatch(Finding::approximate))
                sb.append("\n> ").append(I18n.text(language, "markdown.approximate")).append('\n');
            sb.append("\n## ").append(I18n.text(language, "markdown.byFile")).append("\n\n");
            var byFile = new TreeMap<String, List<Finding>>();
            findings.forEach(f -> byFile.computeIfAbsent(f.file(), _ -> new ArrayList<>()).add(f));
            byFile.forEach((file, list) -> {
                sb.append("### `").append(code(file)).append("`\n\n");
                sb.append(I18n.text(language, "markdown.findings.header")).append("\n|---|---|---|---|---|---|---|---|---|---|---|---|\n");
                list.stream().sorted(Finding.ORDER).forEach(f -> sb.append("| %s | %s | %s | %s | `%s` | %s | %s | %s | %s | %s | %s | %s |\n".formatted(
                        severity(f.severity(), language), f.exploitation().known() ? f.exploitation().label(language) : "—",
                        scoreText(f.cvss(), f.score().version(), language),
                        envScoreText(f, language), code(f.pkg()), md(f.version()),
                        md(f.scope().label()), link(f.id(), f.url()), f.basis().label(language), f.cves().isEmpty() ? "—" : md(f.cveText()),
                        f.fixedIn().isEmpty() ? "—" : md(f.fixedIn()), md(shorten(f.summary(), 110)))));
                sb.append('\n');
            });
        }
        if (!r.unresolved().isEmpty()) {
            sb.append("## ").append(I18n.text(language, "markdown.unresolved", r.unresolved().size())).append("\n\n");
            sb.append(I18n.text(language, "markdown.unresolved.header")).append("\n|---|---|---|---|---|\n");
            r.unresolved().stream().sorted(Comparator.comparing(Unresolved::file).thenComparing(Unresolved::name))
                    .forEach(u -> sb.append("| %s | %s | `%s` | %s | %s |\n".formatted(md(u.file()), md(u.ecosystem().id()), code(u.name()),
                            u.declared().isEmpty() ? "—" : md(u.declared()), md(u.reason().text(language)))));
            sb.append('\n');
        }
        if (split.ignores().said()) ignored(sb, split, language);
        sb.append("## ").append(I18n.text(language, "markdown.notes")).append("\n\n");
        transitiveNotes(sb, r, language);
        sb.append(I18n.text(language, "markdown.notes.text")).append('\n');
        // how components off-the-shelf are found and matched: said when the report holds some
        if (findings.stream().anyMatch(f -> f.ecosystem() == Ecosystem.COTS)
                || r.unresolved().stream().anyMatch(u -> u.ecosystem() == Ecosystem.COTS))
            sb.append(I18n.text(language, "markdown.notes.cots")).append('\n');
        return sb.toString();
    }

    /** The findings the ignore file sets aside, why and until when; its entries expired, and those setting none aside. */
    private static void ignored(StringBuilder sb, Ignores.Split split, I18nLanguage language) {
        sb.append("## ").append(I18n.text(language, "markdown.ignored", split.ignored().size())).append("\n\n");
        if (split.ignored().isEmpty()) {
            sb.append(I18n.text(language, "markdown.ignored.none")).append("\n\n");
        } else {
            sb.append(I18n.text(language, "markdown.ignored.intro")).append("\n\n");
            sb.append(I18n.text(language, "markdown.ignored.header")).append("\n|---|---|---|---|---|---|---|---|---|\n");
            split.ignored().stream().sorted(Comparator.comparing(IgnoredFinding::finding, Finding.ORDER)).forEach(i -> {
                var f = i.finding();
                sb.append("| %s | `%s` | %s | %s | %s | %s | %s | %s | %s |\n".formatted(severity(f.severity(), language), code(f.pkg()),
                        md(f.version()), link(f.id(), f.url()), f.cves().isEmpty() ? "—" : md(f.cveText()),
                        i.rule().until() == null ? "—" : i.rule().until(), i.rule().reason().isEmpty() ? "—" : md(i.rule().reason()),
                        md(f.file()), i.rule().fromVex() ? "VEX `" + code(i.rule().source()) + "`"
                                : I18n.text(language, "markdown.ignored.line", i.rule().line())));
            });
            sb.append('\n');
        }
        if (!split.expired().isEmpty()) {
            sb.append(I18n.text(language, "markdown.ignored.expired")).append("\n\n");
            split.expired().forEach(rule -> sb.append("- ").append(entry(rule, language)).append(" — ")
                    .append(I18n.text(language, "markdown.ignored.expiredOn", rule.until().toString())).append('\n'));
            sb.append('\n');
        }
        if (!split.unused().isEmpty()) {
            sb.append(I18n.text(language, "markdown.ignored.unused")).append("\n\n");
            split.unused().forEach(rule -> sb.append("- ").append(entry(rule, language)).append('\n'));
            sb.append('\n');
        }
    }

    /** An entry of the ignore file, said: "line 4: `CVE-2020-36518`, `lodash` 4.17.15". */
    private static String entry(IgnoreRule rule, I18nLanguage language) {
        String what = "`" + code(rule.id()) + "`" + (rule.pkg().isEmpty() ? "" : ", `" + code(rule.pkg()) + "`")
                + (rule.version().isEmpty() ? "" : " " + md(rule.version()));
        return I18n.text(language, "markdown.ignored.line", rule.line()) + ": " + what;
    }
}
