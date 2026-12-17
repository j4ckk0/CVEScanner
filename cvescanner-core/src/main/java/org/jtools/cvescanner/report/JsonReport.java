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
import java.util.LinkedHashMap;
import java.util.Map;
import org.jtools.cvescanner.cvss.Environment;
import org.jtools.cvescanner.i18n.I18nLanguage;
import org.jtools.cvescanner.json.Json;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.IgnoreRule;
import org.jtools.cvescanner.model.Ignores;
import org.jtools.cvescanner.model.ScanMode;
import org.jtools.cvescanner.model.ScanResult;

/** findings.json, in English, its keys fixed: what a program reads of a scan. */
final class JsonReport {
    private JsonReport() {}

    static String of(ScanResult r, Ignores.Split split, Environment env, boolean preferV4) {
        var findings = split.active();
        var root = new LinkedHashMap<String, Object>();
        root.put("generated", ScanResult.TIMESTAMP_UTC.format(Instant.now()));
        root.put("scanned_directory", r.root().toString());
        if (r.imported() != null) {
            var from = new LinkedHashMap<String, Object>();
            from.put("file", Reports.fileName(r.imported().file()));
            from.put("exported", r.imported().exportedAt() == null ? null : ScanResult.TIMESTAMP_UTC.format(r.imported().exportedAt()));
            from.put("program_version", r.imported().version());
            from.put("rechecked", r.imported().rechecked());
            root.put("imported_analysis", from);
        }
        if (r.mode() == ScanMode.INSTALLED) root.put("scan_mode", "installed");
        var databases = new LinkedHashMap<String, Object>();
        r.snapshots().forEach((file, desc) -> databases.put(file, desc.text(I18nLanguage.ENGLISH)));
        root.put("databases", databases);
        var scoring = new LinkedHashMap<String, Object>();
        scoring.put("preferred_cvss_version", preferV4 ? "4.0" : "3.x");
        scoring.put("environment", env.name(I18nLanguage.ENGLISH));
        scoring.put("reach", env.reach().name());
        scoring.put("confidentiality_requirement", env.confidentiality().code);
        scoring.put("integrity_requirement", env.integrity().code);
        scoring.put("availability_requirement", env.availability().code);
        root.put("scoring", scoring);
        root.put("exploitation_data", r.facts().exploitationData());
        var resolution = r.resolution();
        if (resolution.mavenRepository() != null) {
            root.put("maven_repository", resolution.mavenRepository().toString().replace('\\', '/'));
            root.put("maven_unchecked", r.facts().mavenUnchecked().stream()
                    .map(w -> w.text(I18nLanguage.ENGLISH)).toList());
        }
        if (resolution.gradleCache() != null) {
            root.put("gradle_cache", resolution.gradleCache().toString().replace('\\', '/'));
            root.put("gradle_unchecked", r.facts().gradleUnchecked().stream()
                    .map(w -> w.text(I18nLanguage.ENGLISH)).toList());
        }
        if (resolution.gradleLocked()) root.put("gradle_lockfiles", true);
        if (resolution.directOnly()) root.put("direct_only", true);
        root.put("findings", findings.stream().map(JsonReport::json).toList());
        // in a fixed order, as every other object of the file: two scans of the same projects write the same JSON
        root.put("unresolved_dependencies", r.unresolved().stream().map(u -> {
            var m = new LinkedHashMap<String, Object>();
            m.put("ecosystem", u.ecosystem().id());
            m.put("name", u.name());
            m.put("declared", u.declared());
            m.put("file", u.file());
            m.put("reason", u.reason().text(I18nLanguage.ENGLISH));
            return m;
        }).toList());
        // the ignore file's and the VEX documents', when read: what they set aside, the entries expired and those setting nothing aside
        if (split.ignores().said()) {
            if (split.ignores().read()) root.put("ignore_file", split.ignores().shown());
            if (!split.ignores().vex().isEmpty()) root.put("vex_files", split.ignores().vexSources());
            root.put("ignored_findings", split.ignored().stream().map(i -> {
                var m = json(i.finding());
                m.put("ignore_reason", i.rule().reason());
                m.put("ignore_until", i.rule().until() == null ? null : i.rule().until().toString());
                m.put("ignore_line", i.rule().line());
                if (i.rule().fromVex()) m.put("ignore_vex", i.rule().source());
                return m;
            }).toList());
            root.put("ignore_expired", split.expired().stream().map(JsonReport::json).toList());
            root.put("ignore_unused", split.unused().stream().map(JsonReport::json).toList());
        }
        return Json.write(root);
    }

    private static Map<String, Object> json(IgnoreRule rule) {
        var m = new LinkedHashMap<String, Object>();
        m.put("line", rule.line());
        m.put("id", rule.id());
        m.put("package", rule.pkg());
        m.put("version", rule.version());
        m.put("until", rule.until() == null ? null : rule.until().toString());
        m.put("reason", rule.reason());
        return m;
    }

    private static Map<String, Object> json(Finding f) {
        var m = new LinkedHashMap<String, Object>();
        m.put("severity", f.severity().name());
        m.put("base_severity", f.score().baseSeverity().name());
        m.put("cvss_version", f.score().version());
        m.put("base_score", f.cvss());
        m.put("base_vector", f.score().baseVector());
        m.put("env_score", f.envScore());
        m.put("env_vector", f.score().envVector());
        m.put("env_nomenclature", f.score().envNomenclature());
        m.put("ecosystem", f.ecosystem().id());
        m.put("package", f.pkg());
        m.put("version", f.version());
        m.put("approximate", f.approximate());
        m.put("scope", f.scope().label());
        m.put("file", f.file());
        m.put("id", f.id());
        m.put("cves", f.cves());
        m.put("aliases", f.aliases());
        m.put("match", f.basis().name());
        m.put("match_note", f.basisNote().text(I18nLanguage.ENGLISH));
        m.put("fixed_in", f.fixedIn());
        m.put("summary", f.summary());
        m.put("published", f.published());
        m.put("url", f.url());
        m.put("exploitation", f.exploitation().known() ? f.exploitation().level().code() : null);
        m.put("kev_added", f.exploitation().kevAdded());
        return m;
    }
}
