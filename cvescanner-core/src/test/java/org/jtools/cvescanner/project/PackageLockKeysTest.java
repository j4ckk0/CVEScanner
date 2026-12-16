package org.jtools.cvescanner.project;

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

class PackageLockKeysTest {

    @Test
    void aKeyNamesThePackageOfItsLastFolder() {
        assertEquals("b", PackageLockKeys.name("node_modules/a/node_modules/b"));
        assertEquals("@s/b", PackageLockKeys.name("packages/x/node_modules/@s/b"));
        assertEquals("packages/x", PackageLockKeys.name("packages/x"), "a workspace's key as it is");
    }

    @Test
    void theProjectAndItsWorkspacesAreNoInstalledPackages() {
        assertTrue(PackageLockKeys.installed("node_modules/a"));
        assertFalse(PackageLockKeys.installed(""));
        assertFalse(PackageLockKeys.installed("packages/x"));
    }

    @Test
    void aPackageInstalledUnderAFolderIsKeyedFromIt() {
        assertEquals("node_modules/b", PackageLockKeys.under("", "b"));
        assertEquals("node_modules/a/node_modules/@s/b", PackageLockKeys.under("node_modules/a", "@s/b"));
    }
}
