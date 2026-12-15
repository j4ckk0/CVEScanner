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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What the folder field names: a folder, an analysis file, or nothing a scan can use. */
class TargetTest {

    @TempDir
    Path dir;

    @Test
    void aPathIsAFolderUnlessItNamesAnAnalysisFile() {
        assertEquals(new Target.Folder(Path.of("/data/shop")), Target.of("  /data/shop "));
        assertEquals(new Target.Analysis(Path.of("/data/shop.cvescan")), Target.of("/data/shop.cvescan"));
    }

    @Test
    void blankOrNoPathIsInvalid() {
        assertEquals(new Target.Invalid("   "), Target.of("   "));
        assertEquals(new Target.Invalid("a\0b"), Target.of("a\0b"));
        assertFalse(Target.of("").exists());
        assertNull(Target.of("").folder());
    }

    @Test
    void existsWhenTheFolderIsAFolderAndTheAnalysisAFile() throws IOException {
        assertTrue(Target.of(dir.toString()).exists());
        assertFalse(Target.of(dir.resolve("missing").toString()).exists());
        Path analysis = Files.createFile(dir.resolve("shop.cvescan"));
        assertTrue(Target.of(analysis.toString()).exists());
        assertFalse(Target.of(dir.resolve("other.cvescan").toString()).exists());
    }

    @Test
    void anAnalysisFileOpensChoosersInItsFolder() {
        assertEquals(dir, Target.of(dir.resolve("shop.cvescan").toString()).folder());
        assertEquals(dir, Target.of(dir.toString()).folder());
    }
}
