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

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import org.jtools.cvescanner.analysis.AnalysisFile;

/**
 * What the folder field names: a folder to scan, an analysis file (AnalysisFile) to open or re-check, or nothing a
 * scan can use (blank, or not a path on this system).
 */
sealed interface Target {

    record Folder(Path path) implements Target {}

    record Analysis(Path file) implements Target {}

    record Invalid(String text) implements Target {}

    /** The field's text read once: an analysis file by its extension, any other path a folder. */
    static Target of(String text) {
        String stripped = text.strip();
        if (stripped.isEmpty()) return new Invalid(text);
        try {
            Path p = Path.of(stripped);
            return AnalysisFile.named(p) ? new Analysis(p) : new Folder(p);
        } catch (InvalidPathException _) {
            return new Invalid(text);
        }
    }

    /** Whether there is something to act on: the folder a folder, the analysis file a file. */
    default boolean exists() {
        return switch (this) {
            case Folder f -> Files.isDirectory(f.path());
            case Analysis a -> Files.isRegularFile(a.file());
            case Invalid _ -> false;
        };
    }

    /** Where a file chooser opens from it: the folder, the analysis file's folder; null, the chooser's own default. */
    default Path folder() {
        return switch (this) {
            case Folder f -> f.path();
            case Analysis a -> a.file().toAbsolutePath().getParent();
            case Invalid _ -> null;
        };
    }
}
