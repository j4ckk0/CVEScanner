package org.jtools.cvescanner;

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
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import java.util.Set;
import org.jtools.cvescanner.cvss.Score;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Exploitation;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.MatchBasis;
import org.junit.jupiter.api.Test;

class FindingGroupsTest {

    @Test
    void theScopeColumnShowsAndFiltersByTheLabel() {
        var finding = new Finding(Severity.HIGH, null, Ecosystem.MAVEN, "g:b", "1.0", false, new DependencyScope.Transitive("test", "g:a"),
                "pom.xml", "GHSA-1", List.of(), List.of(), "", "summary", "details", "", "https://example.org/", MatchBasis.ADVISORY, null, null, null);
        var column = new FindingGroups(Set.of(), () -> { }).columns().get(FindingGroups.SCOPE);
        assertEquals("transitive (test) via g:a", column.ofFinding().apply(finding));
        assertEquals("transitive (test) via g:a", column.filter().apply(finding));
    }

    private static Finding finding(String pkg, String id, Exploitation exploitation) {
        return new Finding(Severity.HIGH, new Score(null, null, null, Severity.HIGH, null, null), Ecosystem.NPM, pkg, "1.0", false,
                new DependencyScope.Direct("dependencies"),
                "package.json", id, List.of(), List.of(), "", "summary", "details", "", "https://example.org/", MatchBasis.ADVISORY,
                null, null, exploitation);
    }

    @Test
    void theExploitationColumnShowsThePackagesMostExploitedAndSortsItFirst() {
        var model = new FindingGroups(Set.of(), () -> { });
        var plain = finding("a", "GHSA-1", Exploitation.NONE_KNOWN);
        var poc = finding("b", "GHSA-2", Exploitation.PROOF_OF_CONCEPT);
        var listed = finding("b", "GHSA-3", Exploitation.kev("2021-12-10"));
        model.show(List.of(plain, poc, listed), false);
        model.sortBy(FindingGroups.EXPLOITATION);
        assertEquals("b", ((FindingGroups.Group) model.row(0)).summary().pkg(), "the most exploited first");
        assertEquals(Exploitation.Level.KEV, model.getValueAt(0, FindingGroups.EXPLOITATION));
        assertNull(model.getValueAt(1, FindingGroups.EXPLOITATION), "none known: nothing shown");
        var column = model.columns().get(FindingGroups.EXPLOITATION);
        assertEquals(Exploitation.Level.NONE_KNOWN, column.filter().apply(plain), "the ▾ lists none known too");
        assertEquals("—", FindingsHeader.text(Exploitation.Level.NONE_KNOWN));
    }

    @Test
    void aPackageIsSaidNoneKnownToCisaOnlyWhenEachOfItsFindingsIs() {
        var model = new FindingGroups(Set.of(), () -> { });
        model.show(List.of(finding("a", "GHSA-1", Exploitation.NONE), finding("a", "GHSA-2", Exploitation.NONE_KNOWN),
                finding("b", "GHSA-3", Exploitation.NONE)), false);
        model.sortBy(FindingGroups.EXPLOITATION);
        assertEquals("a", ((FindingGroups.Group) model.row(0)).summary().pkg(), "what nobody looked at may be exploited: first");
        assertNull(model.getValueAt(0, FindingGroups.EXPLOITATION));
        assertEquals(Exploitation.Level.NONE, model.getValueAt(1, FindingGroups.EXPLOITATION));
    }
}
