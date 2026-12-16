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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.BiConsumer;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.project.MavenReader;
import org.jtools.cvescanner.project.ProjectFiles;

/**
 * How a fix of a Maven or Gradle dependency is applied: a declared version upgraded where it is written (by the
 * versions plugin in a pom, by an edit of the build file), a transitive Maven one pinned in its topmost pom; each
 * checked offline against the local repository or Gradle's cache and the project's Java target.
 */
final class JavaFixPlanner {
    private static final Pattern SAFE_PROPERTY = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9._-]*");

    private final Path root;
    private final Machine machine;
    /** Told the shared place (a Maven property, a Gradle variable) a request's version comes from. */
    private final BiConsumer<FixRequest, String> shared;
    private MavenReader.Tree poms;

    JavaFixPlanner(Path root, Machine machine, BiConsumer<FixRequest, String> shared) {
        this.root = root;
        this.machine = machine;
        this.shared = shared;
    }

    FixPlan plan(FixRequest r) throws IOException {
        int colon = r.pkg().indexOf(':');
        String group = r.pkg().substring(0, colon), artifact = r.pkg().substring(colon + 1);
        var steps = new LinkedHashMap<String, Step>();   // one per file and action, two modules sharing one parent's
        OptionalInt target = OptionalInt.empty();
        // per declaration: a declared one upgraded where written; a transitive Maven one follows a declared pom of its
        // chain (a parent managing it, the module itself) or of the sibling it comes through, else is pinned in its
        // topmost pom's dependencyManagement; a transitive Gradle one is left (a constraint to write by hand)
        var declared = r.declarations().stream().filter(d -> !d.scope().transitive()).toList();
        var declaredPoms = new HashSet<Path>();
        for (var d : declared) if (d.file().getFileName().toString().equals(ProjectFiles.POM)) declaredPoms.add(d.file().toAbsolutePath().normalize());
        var pins = new LinkedHashMap<Path, List<FixRequest.Declaration>>();
        boolean governed = false, gradleLeft = false;
        for (var d : r.declarations()) {
            if (!(d.scope() instanceof DependencyScope.Transitive transitive)) continue;
            if (!d.file().getFileName().toString().equals(ProjectFiles.POM)) {
                gradleLeft = true;
                continue;
            }
            var chain = poms().chain(d.file());
            // governed: a declared pom of its chain, or the sibling module it comes through ("transitive via g:b"), upgraded
            String[] through = transitive.via() == null ? new String[0] : transitive.via().strip().split(":");
            var sibling = through.length == 2 ? poms().module(through[0], through[1]) : Optional.<Path>empty();
            boolean bySibling = sibling.isPresent() && poms().chain(sibling.get()).stream().anyMatch(declaredPoms::contains);
            if (bySibling || chain.stream().anyMatch(declaredPoms::contains)) governed = true;
            else if (!chain.isEmpty()) pins.computeIfAbsent(chain.getLast(), _ -> new ArrayList<>()).add(d);
        }
        if (declared.isEmpty() && pins.isEmpty())
            return FixPlan.not(r, Phrase.of(gradleLeft && !governed ? "fix.reason.transitiveGradle" : "fix.reason.transitiveMaven"));
        var notes = new ArrayList<Phrase>();
        for (var d : declared) {
            String name = d.file().getFileName().toString();
            OptionalInt t;
            if (name.equals(ProjectFiles.POM)) {
                var site = poms().versionSite(d.file(), group, artifact);
                if (site.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.versionNotFound", FixPlanner.shown(root, d.file())));
                Path pom = site.get().pom();
                if (!site.get().literal()) shared.accept(r, pom + " " + site.get().property());
                if (!site.get().literal() && !SAFE_PROPERTY.matcher(site.get().property()).matches())
                    return FixPlan.not(r, Phrase.of("fix.reason.unsafe"));
                Optional<Path> mvn = machine.program("mvn");
                if (mvn.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "mvn"));
                if (!versionsPluginCached()) return FixPlan.not(r, Phrase.of("fix.reason.versionsPlugin"));
                var command = new ArrayList<>(List.of(mvn.get().toString(), "-o", "-B", "-q", "-N", "-f", pom.toString()));
                if (site.get().literal())
                    command.addAll(List.of("versions:use-dep-version", "-Dincludes=" + r.pkg(), "-DdepVersion=" + r.to(),
                            "-DforceVersion=true", "-DprocessDependencyManagement=true", "-DgenerateBackupPoms=false"));
                else
                    command.addAll(List.of("versions:set-property", "-Dproperty=" + site.get().property(), "-DnewVersion=" + r.to(),
                            "-DgenerateBackupPoms=false"));
                steps.putIfAbsent(pom + " " + site.get().property(), new Step(null, command, pom.getParent(), Map.of(), List.of(pom)));
                t = poms().javaTarget(d.file());
            } else {
                // a version a lockfile gives is written in the build file beside it, the lockfile then written again
                Path lockfile = name.endsWith(".lockfile") ? d.file() : null;
                Path buildFile = lockfile == null ? d.file() : buildFileFor(lockfile);
                if (buildFile == null) return FixPlan.not(r, Phrase.of("fix.reason.versionNotFound", FixPlanner.shown(root, d.file())));
                String configuration = lockfile == null && d.scope() instanceof DependencyScope.Direct direct ? direct.as() : "implementation";
                Step.TextEdit edit = GradleEdit.of(buildFile, configuration, group, artifact, r.from(), r.to());
                if (edit == null) return FixPlan.not(r, Phrase.of("fix.reason.versionNotFound", FixPlanner.shown(root, buildFile)));
                if (!edit.before().contains(r.pkg())) shared.accept(r, edit.file() + " " + edit.before());
                Path project = gradleProject(buildFile);
                Optional<Path> gradle = machine.program("gradle");
                if (gradle.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "gradle"));
                var command = new ArrayList<>(List.of(gradle.get().toString(), "--offline", "-q", "-p", project.toString(), "dependencies"));
                var touched = new ArrayList<>(List.of(edit.file()));
                if (lockfile != null) {
                    command.add("--write-locks");
                    touched.add(lockfile);
                }
                steps.putIfAbsent(edit.file() + " " + edit.before(), new Step(edit, command, project, Map.of(), touched));
                t = GradleEdit.javaTarget(project);
            }
            if (t.isPresent() && (target.isEmpty() || t.getAsInt() < target.getAsInt())) target = t;
        }
        // a pin: an entry in the topmost pom's dependencyManagement, the pom then read by Maven offline (validate)
        for (var pin : pins.entrySet()) {
            Path rootPom = pin.getKey();
            Optional<Path> mvn = machine.program("mvn");
            if (mvn.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.notInstalled", "mvn"));
            var command = List.of(mvn.get().toString(), "-o", "-B", "-q", "-N", "validate", "-f", rootPom.toString());
            steps.putIfAbsent("pin " + rootPom, new Step(new PomManagedEntry(rootPom, group, artifact, r.to()), command, rootPom.getParent(),
                    Map.of(), List.of(rootPom)));
            notes.add(Phrase.of("fix.note.pinnedMaven", FixPlanner.shown(root, rootPom), r.from()));
            for (var d : pin.getValue()) {
                OptionalInt t = poms().javaTarget(d.file());
                if (t.isPresent() && (target.isEmpty() || t.getAsInt() < target.getAsInt())) target = t;
            }
        }
        if (governed) notes.add(Phrase.of("fix.note.transitiveFollow"));
        if (gradleLeft) notes.add(Phrase.of("fix.note.transitiveGradleLeft"));
        // a pom needs the version in the local Maven repository: versions:use-dep-version resolves nothing, and a version
        // only Gradle has would leave a pom no offline Maven build resolves. Gradle's own check resolves it, offline.
        boolean pom = !pins.isEmpty() || declared.stream().anyMatch(d -> d.file().getFileName().toString().equals(ProjectFiles.POM));
        boolean inMaven = ArtifactJava.inMavenRepository(machine, group, artifact, r.to());
        if (pom && !inMaven) return FixPlan.not(r, Phrase.of("fix.reason.notCachedMaven", r.to()));
        if (!inMaven && !ArtifactJava.inGradleCache(machine, group, artifact, r.to()))
            return FixPlan.not(r, Phrase.of("fix.reason.notCached", r.to()));
        Phrase requirement;
        if (target.isEmpty()) {
            requirement = Phrase.of("fix.requirement.noJavaTarget");
        } else {
            OptionalInt needs = ArtifactJava.of(machine, group, artifact, r.to());
            if (needs.isEmpty()) return FixPlan.not(r, Phrase.of("fix.reason.javaUnknown", r.to()));
            if (needs.getAsInt() > target.getAsInt())
                return FixPlan.not(r, Phrase.of("fix.reason.javaTooNew", r.to(), needs.getAsInt(), target.getAsInt()));
            requirement = Phrase.of("fix.requirement.java", needs.getAsInt(), target.getAsInt());
        }
        // a pin asks first: the library that brings it did not choose that version
        return new FixPlan(r, List.copyOf(steps.values()), null, requirement, FixPlanner.majorJump(r) || !pins.isEmpty(), List.copyOf(notes));
    }

    private MavenReader.Tree poms() throws IOException {
        if (poms == null) poms = MavenReader.Tree.of(ProjectFiles.find(root).poms);
        return poms;
    }

    private boolean versionsPluginCached() {
        Path plugin = machine.mavenRepository().resolve("org/codehaus/mojo/versions-maven-plugin");
        if (!Files.isDirectory(plugin)) return false;
        try (Stream<Path> versions = Files.list(plugin)) {
            return versions.anyMatch(v -> {
                try (Stream<Path> files = Files.list(v)) {
                    return files.anyMatch(f -> f.getFileName().toString().endsWith(".jar"));
                } catch (IOException _) {
                    return false;
                }
            });
        } catch (IOException _) {
            return false;
        }
    }

    /** The build file a lockfile locks: build.gradle(.kts) in its folder, or two folders up from gradle/dependency-locks. */
    private static Path buildFileFor(Path lockfile) {
        Path dir = lockfile.getParent();
        if (dir != null && dir.getFileName() != null && dir.getFileName().toString().equals("dependency-locks"))
            dir = dir.getParent() == null ? null : dir.getParent().getParent();
        if (dir == null) return null;
        for (String n : List.of("build.gradle.kts", "build.gradle")) if (Files.isRegularFile(dir.resolve(n))) return dir.resolve(n);
        return null;
    }

    /** The Gradle project a build file or a catalog belongs to: the nearest folder up with a settings file, else its own. */
    private Path gradleProject(Path file) {
        Path own = file.getParent();
        if (file.getFileName().toString().endsWith(".versions.toml") && own.getFileName() != null
                && own.getFileName().toString().equals("gradle")) own = own.getParent();
        for (Path dir = own; dir != null && dir.startsWith(root); dir = dir.getParent())
            if (Files.isRegularFile(dir.resolve("settings.gradle")) || Files.isRegularFile(dir.resolve("settings.gradle.kts"))) return dir;
        return own;
    }
}
