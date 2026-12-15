package org.jtools.cvescanner.model;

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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class DependencyScopeTest {

    @Test
    void theLabelsAreThoseTheReportsHaveAlwaysShown() {
        assertEquals("compile", new DependencyScope.Direct("compile").label());
        assertEquals("direct (dev)", DependencyScope.lockfile(true, "dev").label());
        assertEquals("transitive", DependencyScope.lockfile(false, null).label());
        assertEquals("transitive (test)", DependencyScope.lockfile(false, "test").label());
        assertEquals("transitive via g:a", new DependencyScope.Transitive(null, "g:a").label());
        assertEquals("transitive (runtime) via g:a", new DependencyScope.Transitive("runtime", "g:a").label());
        assertEquals("transitive (runtime)", new DependencyScope.Transitive("runtime", "g:a").withoutVia().label());
        assertEquals("installed", DependencyScope.INSTALLED.label());
    }

    @Test
    void anEmptyPartIsNoPart() {
        assertEquals(new DependencyScope.Direct("direct"), new DependencyScope.Direct("direct", ""));
        assertEquals(new DependencyScope.Transitive(null, null), new DependencyScope.Transitive("", ""));
    }

    @Test
    void onlyABroughtDependencyIsTransitive() {
        assertTrue(DependencyScope.lockfile(false, "dev").transitive());
        assertFalse(DependencyScope.lockfile(true, "dev").transitive());
        assertFalse(DependencyScope.INSTALLED.transitive());
        // a Gradle configuration is the project's own, whatever its name
        assertFalse(new DependencyScope.Direct("transitiveImplementation").transitive());
    }
}
