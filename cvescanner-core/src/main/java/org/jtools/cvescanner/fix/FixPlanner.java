package org.jtools.cvescanner.fix;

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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;

/**
 * How each fix asked for would be applied, by the project's own build tool in its offline mode, or why it cannot be:
 * the tool is not installed (nothing is installed), the new version needs a newer Java or Node than the project
 * targets or that cannot be checked offline, the dependency is transitive in a Gradle build, the version is written in
 * a way no tool changes, the package is a Python one. Nothing is run here: the plans are shown first, and run
 * (ToolRunner) once confirmed. What a request of any ecosystem is checked for is here; JavaFixPlanner and
 * NpmFixPlanner plan the rest.
 */
public final class FixPlanner {

    private static final Pattern LEADING_NUMBER = Pattern.compile("^\\D*(\\d+)");
    /** What may go on a tool's command line: a name or a version from a project or a database, never an option. */
    private static final Pattern SAFE_VERSION = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._+~-]*");
    private static final Pattern SAFE_MAVEN_NAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9._-]*:[A-Za-z0-9_][A-Za-z0-9._-]*");
    private static final Pattern SAFE_NPM_NAME = Pattern.compile("(@[A-Za-z0-9_][A-Za-z0-9._~-]*/)?[A-Za-z0-9_][A-Za-z0-9._~-]*");

    private final JavaFixPlanner javaPlanner;
    private final NpmFixPlanner npmPlanner;
    /** The shared places (a Maven property, a Gradle variable) each request's version comes from, found while planning. */
    private final Map<FixRequest, List<String>> sharedSites = new HashMap<>();

    public FixPlanner(Path root, Machine machine) {
        Path folder = root.toAbsolutePath().normalize();
        this.javaPlanner = new JavaFixPlanner(folder, machine, this::shared);
        this.npmPlanner = new NpmFixPlanner(folder, machine);
    }

    /**
     * The plans of these requests. Packages whose version is one shared place (a Maven property, a Gradle variable:
     * the Spring modules' spring.version) are all raised to the highest of their fixes, each planned and checked again
     * for it: applied one after another, they would otherwise leave the place at the last one's, below another's fix.
     */
    public List<FixPlan> plan(List<FixRequest> requests) {
        var plans = new ArrayList<FixPlan>(requests.stream().map(this::plan).toList());
        var bySite = new LinkedHashMap<String, List<Integer>>();
        for (int i = 0; i < plans.size(); i++)
            for (String site : sharedSites.getOrDefault(plans.get(i).request(), List.of())) bySite.computeIfAbsent(site, _ -> new ArrayList<>()).add(i);
        for (var group : bySite.values()) {
            if (group.size() < 2) continue;
            String highest = group.stream().map(i -> plans.get(i).request().to()).max(Ecosystem.MAVEN.versionOrder()).orElseThrow();
            String names = String.join(", ", group.stream().map(i -> plans.get(i).request().pkg()).toList());
            for (int i : group) {
                var r = plans.get(i).request();
                FixPlan p = r.to().equals(highest) ? plans.get(i)
                        : plan(new FixRequest(r.ecosystem(), r.pkg(), r.from(), highest, r.declarations()));
                plans.set(i, p.withNote(Phrase.of("fix.note.shared", names, highest)));
            }
        }
        return List.copyOf(plans);
    }

    private void shared(FixRequest r, String site) {
        sharedSites.computeIfAbsent(r, _ -> new ArrayList<>()).add(site);
    }

    FixPlan plan(FixRequest r) {
        if (r.to() == null || r.to().isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.noFix"));
        if (r.ecosystem() == Ecosystem.COTS) return FixPlan.not(r, Phrase.of("fix.reason.cots"));
        if (r.declarations().stream().anyMatch(d -> d.scope() instanceof DependencyScope.Installed)) return FixPlan.not(r, Phrase.of("fix.reason.installed"));
        if (r.ecosystem() == Ecosystem.PYPI) return FixPlan.not(r, Phrase.of("fix.reason.pypi"));
        if (r.declarations().isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notDeclared"));
        if (!SAFE_VERSION.matcher(r.to()).matches() || !(r.ecosystem() == Ecosystem.NPM ? SAFE_NPM_NAME : SAFE_MAVEN_NAME).matcher(r.pkg()).matches())
            return FixPlan.not(r, Phrase.of("fix.reason.unsafe"));
        try {
            return r.ecosystem() == Ecosystem.NPM ? npmPlanner.plan(r) : javaPlanner.plan(r);
        } catch (IOException e) {
            return FixPlan.not(r, Phrase.of("fix.reason.unreadable", e.getMessage()));
        }
    }

    /** The major version changes: 2.x to 3.x, the first number of the version. */
    static boolean majorJump(FixRequest r) {
        Matcher a = LEADING_NUMBER.matcher(r.from()), b = LEADING_NUMBER.matcher(r.to());
        return a.find() && b.find() && !a.group(1).equals(b.group(1));
    }

    /** A file as a plan names it: from the folder scanned, with forward slashes. */
    static String shown(Path root, Path p) {
        return (p.startsWith(root) ? root.relativize(p) : p).toString().replace('\\', '/');
    }
}
