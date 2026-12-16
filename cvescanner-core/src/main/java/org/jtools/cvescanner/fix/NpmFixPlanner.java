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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.io.TextFiles;
import org.jtools.cvescanner.json.Json;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.project.NpmReader;
import org.jtools.cvescanner.project.ProjectFiles;

/**
 * How a fix of an npm package is applied: a declared one upgraded by its project's tool (npm, yarn 1 or 2+, pnpm), a
 * transitive one overridden in package.json or pnpm-workspace.yaml, each checked offline against the project's Node.
 */
final class NpmFixPlanner {
    private static final Map<String, String> NPM_OFFLINE = Map.of("npm_config_offline", "true");
    /** yarn 2+ offline, its scripts not run, and allowed to write its lockfile even on a CI machine, where it would refuse. */
    private static final Map<String, String> YARN_BERRY_OFFLINE = Map.of("YARN_ENABLE_NETWORK", "0", "YARN_ENABLE_SCRIPTS", "0",
            "YARN_ENABLE_IMMUTABLE_INSTALLS", "false");

    private final Path root;
    private final Machine machine;

    NpmFixPlanner(Path root, Machine machine) {
        this.root = root;
        this.machine = machine;
    }

    FixPlan plan(FixRequest r) throws IOException {
        var steps = new LinkedHashMap<Path, Step>();
        var pinned = new LinkedHashSet<Phrase>();
        boolean askFirst = false;
        String projectNode = null;
        // a folder declaring the package upgrades it there; a folder having it only through others overrides it
        var declaredIn = new HashSet<Path>();
        for (var d : r.declarations()) if (!d.scope().transitive()) declaredIn.add(d.file().getParent());
        for (var d : r.declarations()) {
            if (d.scope() instanceof DependencyScope.Direct direct && direct.as().equals("peerDependencies"))
                return FixPlan.not(r, Phrase.of("fix.reason.peer"));
            Path dir = d.file().getParent();
            if (d.scope().transitive()) {
                if (declaredIn.contains(dir) || steps.containsKey(dir)) continue;
                var override = override(r, d.file(), pinned);
                if (override.notApplicable() != null) return FixPlan.not(r, override.notApplicable());
                askFirst |= override.askFirst();
                steps.put(dir, override.step());
                String node = Json.str(Json.obj(Json.obj(Json.parse(TextFiles.read(dir.resolve(ProjectFiles.PACKAGE_JSON)))).get("engines")), "node");
                if (node != null) projectNode = node;
                continue;
            }
            Path packageJson = dir.resolve(ProjectFiles.PACKAGE_JSON);
            if (!Files.isRegularFile(packageJson)) return FixPlan.not(r, Phrase.of("fix.reason.versionNotFound", FixPlanner.shown(root, d.file())));
            var json = Json.obj(Json.parse(TextFiles.read(packageJson)));
            boolean dev = Json.obj(json.get("devDependencies")).containsKey(r.pkg()) && !Json.obj(json.get("dependencies")).containsKey(r.pkg());
            String node = Json.str(Json.obj(json.get("engines")), "node");
            if (node != null) projectNode = node;
            String range = rangeOperator(json, r.pkg());
            String spec = r.pkg() + "@" + r.to();
            Step step;
            if (Files.isRegularFile(dir.resolve("yarn.lock"))) {
                Optional<Path> yarn = machine.program("yarn");
                if (yarn.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "yarn"));
                var touched = List.of(packageJson, dir.resolve("yarn.lock"));
                if (yarnBerry(dir)) {
                    step = new Step(null, List.of(yarn.get().toString(), "up", spec), dir, YARN_BERRY_OFFLINE, touched);
                    if (!range.isEmpty()) pinned.add(Phrase.of("fix.note.pinned", "yarn", r.to(), range));
                } else {
                    // yarn 1 writes "^" only as given, "~" and an exact version by its options. On Windows yarn.cmd goes
                    // through cmd.exe, where a caret escapes the next character: the version is pinned there instead.
                    boolean caret = range.equals("^") && !machine.windows();
                    var command = new ArrayList<>(List.of(yarn.get().toString(), "add", caret ? r.pkg() + "@^" + r.to() : spec,
                            "--offline", "--ignore-scripts"));
                    if (!caret) command.add(range.equals("~") ? "--tilde" : "--exact");
                    if (range.equals("^") && !caret) pinned.add(Phrase.of("fix.note.pinnedWindows", r.to()));
                    if (dev) command.add("--dev");
                    step = new Step(null, command, dir, Map.of(), touched);
                }
            } else if (Files.isRegularFile(dir.resolve("pnpm-lock.yaml"))) {
                Optional<Path> pnpm = machine.program("pnpm");
                if (pnpm.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "pnpm"));
                var command = new ArrayList<>(List.of(pnpm.get().toString(), "add", spec, "--offline", "--ignore-scripts"));
                if (dev) command.add("-D");
                step = new Step(null, command, dir, Map.of(), List.of(packageJson, dir.resolve("pnpm-lock.yaml")));
                if (!range.isEmpty()) pinned.add(Phrase.of("fix.note.pinned", "pnpm", r.to(), range));
            } else {
                Optional<Path> npm = machine.program("npm");
                if (npm.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "npm"));
                if (!NodeEngines.tarballCached(machine, r.pkg(), r.to())) return FixPlan.not(r, Phrase.of("fix.reason.notCachedNpm", r.to()));
                var command = new ArrayList<>(List.of(npm.get().toString(), "install", spec, "--offline", "--ignore-scripts",
                        dev ? "--save-dev" : "--save"));
                if (range.isEmpty()) command.add("--save-exact");
                var environment = new java.util.HashMap<>(NPM_OFFLINE);
                if (!range.isEmpty()) environment.put("npm_config_save_prefix", range);
                step = new Step(null, command, dir, environment,
                        List.of(packageJson, dir.resolve("package-lock.json"), dir.resolve("npm-shrinkwrap.json")));
            }
            steps.putIfAbsent(dir, step);
        }
        Phrase requirement = null;
        if (projectNode != null) {
            Optional<String> needs = NodeEngines.of(machine, r.pkg(), r.to());
            if (needs.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.nodeUnknown", r.to()));
            String lowestNeeded = needs.get().isEmpty() ? null : NpmReader.minVersion(needs.get()).version();
            String lowestTargeted = NpmReader.minVersion(projectNode).version();
            if (lowestNeeded != null && lowestTargeted != null && Ecosystem.NPM.compare(lowestNeeded, lowestTargeted) > 0)
                return FixPlan.not(r, Phrase.of("fix.reason.nodeTooNew", r.to(), needs.get(), projectNode));
            requirement = needs.get().isEmpty() ? Phrase.of("fix.requirement.nodeAny", projectNode)
                    : Phrase.of("fix.requirement.node", needs.get(), projectNode);
        }
        return new FixPlan(r, List.copyOf(steps.values()), null, requirement, FixPlanner.majorJump(r) || askFirst, List.copyOf(pinned));
    }

    /** An override's step, or why there is none; whether it asks first (a dependent's range left, or not known). */
    private record Override(Step step, Phrase notApplicable, boolean askFirst) {}

    /**
     * The package, transitive in this lockfile's project, overridden to the fixed version: its vulnerable copy only where
     * the tool can say so (npm under the dependents using it, pnpm by its version, yarn 2+ by the specs it is locked
     * under); with yarn 1, which cannot, only when no other version is locked. The notes say a dependent whose range
     * the fixed version leaves, or that the ranges are not known.
     */
    private Override override(FixRequest r, Path lockfile, Set<Phrase> notes) throws IOException {
        Path dir = lockfile.getParent();
        Path packageJson = dir.resolve(ProjectFiles.PACKAGE_JSON);
        if (!Files.isRegularFile(packageJson)) return new Override(null, Phrase.of("fix.reason.versionNotFound", FixPlanner.shown(root, lockfile)), false);
        var json = Json.obj(Json.parse(TextFiles.read(packageJson)));
        var found = NpmDependents.of(lockfile, r.pkg(), r.from());
        String selector = r.pkg() + "@" + r.from();
        Step step;
        switch (lockfile.getFileName().toString()) {
            case "yarn.lock" -> {
                Optional<Path> yarn = machine.program("yarn");
                if (yarn.isEmpty()) return new Override(null, Phrase.of("fix.reason.notInstalled", "yarn"), false);
                var touched = List.of(packageJson, lockfile);
                if (yarnBerry(dir)) {
                    var members = new LinkedHashMap<String, String>();
                    for (String spec : found.descriptors()) members.put(spec, "npm:" + r.to());
                    if (members.isEmpty()) members.put(r.pkg() + "@npm:" + r.from(), "npm:" + r.to());
                    step = new Step(new PackageJsonMembers(packageJson, List.of("resolutions"), members, lockfile),
                            List.of(yarn.get().toString(), "install"), dir, YARN_BERRY_OFFLINE, touched);
                } else {
                    var others = new java.util.TreeSet<>(found.locked());
                    others.remove(r.from());
                    if (!others.isEmpty())
                        return new Override(null, Phrase.of("fix.reason.yarn1Override", r.pkg(), String.join(", ", others)), false);
                    step = new Step(new PackageJsonMembers(packageJson, List.of("resolutions"), Map.of(r.pkg(), r.to()), lockfile),
                            List.of(yarn.get().toString(), "install", "--offline", "--ignore-scripts"), dir, Map.of(), touched);
                }
            }
            case "pnpm-lock.yaml" -> {
                Optional<Path> pnpm = machine.program("pnpm");
                if (pnpm.isEmpty()) return new Override(null, Phrase.of("fix.reason.notInstalled", "pnpm"), false);
                Path workspace = dir.resolve("pnpm-workspace.yaml");
                // pnpm 10 and later read overrides from pnpm-workspace.yaml; a project still using package.json's "pnpm" keeps it
                Step.Edit edit = json.get("pnpm") instanceof Map<?, ?>
                        ? new PackageJsonMembers(packageJson, List.of("pnpm", "overrides"), Map.of(selector, r.to()), lockfile)
                        : new PnpmWorkspaceOverride(workspace, selector, r.to(), lockfile);
                step = new Step(edit, List.of(pnpm.get().toString(), "install", "--offline", "--ignore-scripts", "--no-frozen-lockfile"),
                        dir, Map.of(), List.of(packageJson, lockfile, workspace));
            }
            default -> {
                Optional<Path> npm = machine.program("npm");
                if (npm.isEmpty()) return new Override(null, Phrase.of("fix.reason.notInstalled", "npm"), false);
                if (!NodeEngines.tarballCached(machine, r.pkg(), r.to()))
                    return new Override(null, Phrase.of("fix.reason.notCachedNpm", r.to()), false);
                // under each dependent using the vulnerable copy, "mkdirp@0.5.5": {"minimist": "1.2.6"}: npm 10 ignores a
                // key naming the overridden package's own version once a lockfile is there
                var edits = new ArrayList<Step.Edit>();
                for (var asked : found.asked())
                    if (asked.by() != null && edits.stream().noneMatch(e -> ((PackageJsonMembers) e).path().contains(asked.by())))
                        edits.add(new PackageJsonMembers(packageJson, List.of("overrides", asked.by()), Map.of(r.pkg(), r.to()), lockfile));
                if (edits.isEmpty()) edits.add(new PackageJsonMembers(packageJson, List.of("overrides"), Map.of(r.pkg(), r.to()), lockfile));
                step = new Step(edits.size() == 1 ? edits.getFirst() : new EditAll(edits),
                        List.of(npm.get().toString(), "install", "--offline", "--ignore-scripts"), dir, NPM_OFFLINE,
                        List.of(packageJson, lockfile, dir.resolve("npm-shrinkwrap.json")));
            }
        }
        boolean askFirst = false;
        for (var asked : found.asked()) {
            if (NpmRange.satisfies(r.to(), asked.range()).orElse(false)) continue;
            askFirst = true;
            notes.add(asked.by() == null ? Phrase.of("fix.note.outsideRange", r.to(), asked.range())
                    : Phrase.of("fix.note.outsideRangeOf", r.to(), asked.by(), asked.range()));
        }
        if (!found.rangesKnown()) {
            askFirst = true;
            notes.add(Phrase.of("fix.note.rangesUnknown"));
        }
        return new Override(step, null, askFirst);
    }

    /**
     * How package.json writes the package's version, so that the fix writes the new one alike: "^" or "~" before it, or
     * "" for an exact version. Anything else (a range, a tag, a URL) gets an exact version, the one checked.
     */
    static String rangeOperator(Map<String, Object> packageJson, String pkg) {
        for (String section : List.of("dependencies", "devDependencies", "optionalDependencies")) {
            String declared = Json.str(Json.obj(packageJson.get(section)), pkg);
            if (declared == null) continue;
            declared = declared.strip();
            if (declared.startsWith("^") || declared.startsWith("~")) return declared.substring(0, 1);
            return "";
        }
        return "";
    }

    /** Yarn 2 and later: a .yarnrc.yml beside, or a lockfile of their format. */
    private static boolean yarnBerry(Path dir) throws IOException {
        return Files.isRegularFile(dir.resolve(".yarnrc.yml")) || TextFiles.read(dir.resolve("yarn.lock")).contains("__metadata:");
    }
}
