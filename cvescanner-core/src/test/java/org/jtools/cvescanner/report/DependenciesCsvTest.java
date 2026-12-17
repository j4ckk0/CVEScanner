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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.jtools.cvescanner.cvss.Rating;
import org.jtools.cvescanner.cvss.Score;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.model.Dependency;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.MatchBasis;
import org.junit.jupiter.api.Test;

class DependenciesCsvTest {

    private static Dependency dep(String name, String version, String file, DependencyScope scope, List<String> parents) {
        return new Dependency(Ecosystem.NPM, name, version, file, scope, false, null, parents);
    }

    private static Finding finding(String name, String version, String file, Severity severity, String id) {
        return new Finding(severity, new Score(null, null, null, severity, null, null), Ecosystem.NPM, name, version, false,
                new DependencyScope.Transitive(null, null), file, id, List.of(), List.of(), "", "summary", "details", "", "https://example.org/" + id,
                MatchBasis.ADVISORY, Phrase.of("match.note.advisory"), new Rating(severity, null, null, null), null);
    }

    @Test
    void eachDependencyFollowedByWhatItBringsItsPathAndItsWorstFinding() {
        var deps = List.of(
                dep("b", "1.0.0", "x/package-lock.json", new DependencyScope.Transitive(null, null), List.of("a@1.0.0")),
                dep("a", "1.0.0", "x/package-lock.json", new DependencyScope.Direct("direct"), List.of()),
                dep("z", "2.0.0", "x/package-lock.json", new DependencyScope.Direct("direct"), List.of()),
                dep("c", "1.0.0", "x/package-lock.json", new DependencyScope.Transitive(null, null), List.of("a@1.0.0", "b@1.0.0")),
                dep("q", "3.0.0", "x/package-lock.json", new DependencyScope.Transitive(null, null), null),
                dep("a", "1.0.0", "a/package-lock.json", new DependencyScope.Direct("direct"), List.of()));
        var findings = List.of(finding("c", "1.0.0", "x/package-lock.json", Severity.MEDIUM, "GHSA-2"),
                finding("c", "1.0.0", "x/package-lock.json", Severity.CRITICAL, "GHSA-1"),
                finding("c", "1.0.0", "other/package-lock.json", Severity.LOW, "GHSA-3"));
        assertEquals("""
                ecosystem,package,version,file,scope,depth,path,findings,worst_severity,advisories
                npm,a,1.0.0,a/package-lock.json,direct,0,a 1.0.0,0,,
                npm,a,1.0.0,x/package-lock.json,direct,0,a 1.0.0,0,,
                npm,b,1.0.0,x/package-lock.json,transitive,1,a 1.0.0 > b 1.0.0,0,,
                npm,c,1.0.0,x/package-lock.json,transitive,2,a 1.0.0 > b 1.0.0 > c 1.0.0,2,CRITICAL,GHSA-1;GHSA-2
                npm,z,2.0.0,x/package-lock.json,direct,0,z 2.0.0,0,,
                npm,q,3.0.0,x/package-lock.json,transitive,,q 3.0.0,0,,
                """, CsvReports.dependencies(deps, findings),
                "files in order; b's row before c's though c found later; q, its parents not recorded, last");
        // one package version in two scopes of one file (managed, and used): two rows, each with its own findings
        var twice = List.of(dep("j", "2.9.8", "pom.xml", new DependencyScope.Direct("dependencyManagement"), List.of()),
                dep("j", "2.9.8", "pom.xml", new DependencyScope.Direct("compile"), List.of()),
                dep("k", "1.0", "pom.xml", new DependencyScope.Transitive(null, "j"), List.of("j@2.9.8")));
        var managed = finding("j", "2.9.8", "pom.xml", Severity.HIGH, "GHSA-m");
        var used = new Finding(Severity.LOW, managed.score(), Ecosystem.NPM, "j", "2.9.8", false, new DependencyScope.Direct("compile"), "pom.xml", "GHSA-u",
                List.of(), List.of(), "", "s", "d", "", "https://example.org/u", MatchBasis.ADVISORY, Phrase.of("match.note.advisory"),
                new Rating(Severity.LOW, null, null, null), null);
        managed = new Finding(Severity.HIGH, managed.score(), Ecosystem.NPM, "j", "2.9.8", false, new DependencyScope.Direct("dependencyManagement"), "pom.xml", "GHSA-m",
                List.of(), List.of(), "", "s", "d", "", "https://example.org/m", MatchBasis.ADVISORY, Phrase.of("match.note.advisory"),
                new Rating(Severity.HIGH, null, null, null), null);
        assertEquals("""
                ecosystem,package,version,file,scope,depth,path,findings,worst_severity,advisories
                npm,j,2.9.8,pom.xml,dependencyManagement,0,j 2.9.8,1,HIGH,GHSA-m
                npm,k,1.0,pom.xml,transitive via j,1,j 2.9.8 > k 1.0,0,,
                npm,j,2.9.8,pom.xml,compile,0,j 2.9.8,1,LOW,GHSA-u
                """, CsvReports.dependencies(twice, List.of(managed, used)));

        // b left out (a filter): c goes under a, its nearest parent listed, its path still in full
        String withoutB = CsvReports.dependencies(deps.stream().filter(d -> !d.name().equals("b")).toList(), findings);
        assertEquals("npm,c,1.0.0,x/package-lock.json,transitive,2,a 1.0.0 > b 1.0.0 > c 1.0.0,2,CRITICAL,GHSA-1;GHSA-2",
                withoutB.lines().toList().get(3));
    }
}
