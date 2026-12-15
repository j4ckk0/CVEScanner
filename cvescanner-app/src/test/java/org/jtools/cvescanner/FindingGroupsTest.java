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

import java.util.List;
import java.util.Set;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.MatchBasis;
import org.junit.jupiter.api.Test;

class FindingGroupsTest {

    @Test
    void theScopeColumnShowsAndFiltersByTheLabel() {
        var finding = new Finding(Severity.HIGH, null, Ecosystem.MAVEN, "g:b", "1.0", false, new DependencyScope.Transitive("test", "g:a"),
                "pom.xml", "GHSA-1", List.of(), List.of(), "", "summary", "details", "", "https://example.org/", MatchBasis.ADVISORY, null, null);
        var column = new FindingGroups(Set.of(), () -> { }).columns().get(FindingGroups.SCOPE);
        assertEquals("transitive (test) via g:a", column.ofFinding().apply(finding));
        assertEquals("transitive (test) via g:a", column.filter().apply(finding));
    }
}
