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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.jtools.cvescanner.cvss.Environment;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.i18n.I18nLanguage;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.ignore.Ignores;
import org.jtools.cvescanner.model.ScanResult;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class Reports {
    private Reports() {}

    /** The CycloneDX SBOM's file name: .cdx.json, as the tools that read one look for it. */
    public static final String SBOM = "bom.cdx.json";

    /** The dependencies' tree, one row per dependency with its path from the declared one. */
    public static final String DEPENDENCIES = "dependencies.csv";

    public static List<Path> writeAll(ScanResult r, Ignores.Split split, Path outDir, List<Phrase> filters,
                                      Environment env, boolean preferV4, I18nLanguage language) throws IOException {
        return writeAll(r, split, outDir, filters, env, preferV4, language, false);
    }

    /**
     * Writes report.md, in this language, and findings.csv, dependencies.csv, findings.json and bom.cdx.json
     * (CycloneDX), in English whatever the language: their readers are programs. The findings reported are the split's
     * active ones; those it sets aside have a section of their own in report.md and findings.json, an analysis in the
     * SBOM, and are in neither CSV.
     *
     * @param hideTransitive the indirect dependencies left out of dependencies.csv, as the filter leaves out their findings
     * @return the paths written
     */
    public static List<Path> writeAll(ScanResult r, Ignores.Split split, Path outDir, List<Phrase> filters,
                               Environment env, boolean preferV4, I18nLanguage language, boolean hideTransitive) throws IOException {
        Files.createDirectories(outDir);
        Path md = outDir.resolve("report.md"), csv = outDir.resolve("findings.csv"), deps = outDir.resolve(DEPENDENCIES),
                json = outDir.resolve("findings.json"), bom = outDir.resolve(SBOM);
        Files.writeString(md, MarkdownReport.of(r, split, filters, env, preferV4, language), UTF_8);
        Files.writeString(csv, CsvReports.findings(split.active(), env), UTF_8);
        var shown = hideTransitive ? r.dependencies().stream().filter(d -> !d.transitive()).toList() : r.dependencies();
        Files.writeString(deps, CsvReports.dependencies(shown, split.active()), UTF_8);
        Files.writeString(json, JsonReport.of(r, split, env, preferV4), UTF_8);
        Files.writeString(bom, CycloneDx.bom(r, split, env), UTF_8);
        return List.of(md, csv, deps, json, bom);
    }

    public static String scoringText(boolean preferV4, I18nLanguage language) {
        return I18n.text(language, preferV4 ? "scoring.prefer4" : "scoring.prefer3");
    }

    public static String scoringText(boolean preferV4) { return scoringText(preferV4, I18n.language()); }

    /** An analysis file's name, without the folder it was opened from on this computer. */
    static String fileName(String path) {
        if (path == null) return "?";
        int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return path.substring(slash + 1);
    }
}
