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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jtools.cvescanner.model.DependencyTree;
import org.jtools.cvescanner.model.Dependency;
import org.jtools.cvescanner.cvss.Environment;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.i18n.I18nLanguage;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.PackageSummary;

/** findings.csv and dependencies.csv, in English: a spreadsheet's or a program's rows, safe to open in a spreadsheet. */
final class CsvReports {
    private CsvReports() {}

    /**
     * dependencies.csv: each dependency once, file by file in tree order (each followed by what it brings), with its
     * depth (0 declared, empty when its file does not record what brings it), its path from the declared one, and its
     * findings: how many, the worst severity, the advisories.
     */
    static String dependencies(List<Dependency> dependencies, List<Finding> findings) {
        var sb = new StringBuilder("ecosystem,package,version,file,scope,depth,path,findings,worst_severity,advisories\n");
        var byDependency = DependencyTree.findingsBy(findings);
        for (DependencyTree tree : DependencyTree.of(dependencies))
            for (DependencyTree.Row row : tree.rows()) {
                Dependency d = row.dependency();
                var own = byDependency.getOrDefault(DependencyTree.key(d), List.of());
                var path = new ArrayList<String>();
                if (row.depth() != null) d.parents().forEach(p -> path.add(DependencyTree.shown(p)));
                path.add(d.name() + " " + d.version());
                Severity worst = own.stream().map(Finding::severity).max(Comparator.naturalOrder()).orElse(null);
                sb.append(Stream.of(d.ecosystem().id(), d.name(), d.version(), d.file(), d.scope().label(),
                        row.depth() == null ? "" : String.valueOf(d.parents().size()), String.join(" > ", path), String.valueOf(own.size()),
                        worst == null ? "" : worst.name(), String.join(";", own.stream().map(Finding::id).distinct().sorted().toList()))
                        .map(CsvReports::cell).collect(Collectors.joining(","))).append('\n');
            }
        return sb.toString();
    }

    /**
     * A CSV cell. Text that a spreadsheet would read as a formula (=, +, -, @, a tab or a carriage return first) is
     * written after a quote, as OWASP advises: an advisory's summary opened in Excel runs nothing. Numbers are written
     * as they are.
     */
    private static String cell(Object o) {
        String s = o == null ? "" : o.toString();
        if (o instanceof String && !s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        return s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r") ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    /**
     * findings.csv: a row per finding, its columns in the order and under the English names of the window's findings
     * table (its package's advisory count and version to upgrade to repeated on each of its rows), then what only the
     * file gives: the base severity, the two vectors, the environment, whether the version is approximate, the link;
     * then what CISA says of exploitation (kev, active, poc, none or empty) and the day the CVE entered its catalogue;
     * last, the environment score's CVSS 4.0 name (CVSS-BE, CVSS-BTE).
     */
    static String findings(List<Finding> findings, Environment env) {
        var sb = new StringBuilder("Package,Version,Vulnerabilities,CVE,Severity,CVSS base score,Environment score,CVSS version,"
                + "Fixed in,Published,Summary,Advisory,Ecosystem,Upgrade to,Match,Scope,Path,File,"
                + "Base severity,CVSS base vector,Environment vector,Environment,Approximate,URL,Exploitation,KEV added,Environment nomenclature\n");
        var packages = new HashMap<List<Object>, PackageSummary>();
        for (PackageSummary p : PackageSummary.of(findings)) packages.put(List.of(p.ecosystem(), p.pkg(), p.version()), p);
        for (var f : findings) {
            PackageSummary p = packages.get(List.of(f.ecosystem(), f.pkg(), f.version()));
            sb.append(Stream.of(f.pkg(), f.version(), p.vulnerabilities(), String.join(" ", f.cves()), f.severity(), f.cvss(),
                    f.envScore(), f.score().version(), f.fixedIn(), f.publishedDate(), f.summary(), f.id(), f.ecosystem().id(),
                    p.upgradeTo(I18nLanguage.ENGLISH), f.basis().name(), f.scope().label(), f.folder(), f.file(),
                    f.score().baseSeverity(), f.score().baseVector(), f.score().envVector(), env.name(I18nLanguage.ENGLISH),
                    f.approximate(), f.url(), f.exploitation().level().code(), f.exploitation().kevAdded(),
                    f.score().envNomenclature()).map(CsvReports::cell).collect(Collectors.joining(","))).append('\n');
        }
        return sb.toString();
    }
}
