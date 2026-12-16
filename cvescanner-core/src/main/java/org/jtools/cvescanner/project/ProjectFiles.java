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


import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.jtools.cvescanner.ignore.VexFile;
import org.jtools.cvescanner.model.ScanMode;

public final class ProjectFiles {
    /** File names that the scan, the readers and the fixes all look for. */
    public static final String POM = "pom.xml", PACKAGE_JSON = "package.json", NODE_MODULES = "node_modules";
    /** In an installed product, only these hidden folders are passed over: .venv, node_modules/.pnpm hold what runs. */
    static final Set<String> VERSION_CONTROL = Set.of(".git", ".svn", ".hg");
    static final Set<String> SKIP_DIRS = Set.of(NODE_MODULES, "target", "build", "dist", "out", "bower_components", "vendor");
    public final List<Path> poms = new ArrayList<>(), gradle = new ArrayList<>(), catalogs = new ArrayList<>(),
            gradleProps = new ArrayList<>(), packageJsons = new ArrayList<>();
    /** Gradle's lockfiles: gradle.lockfile, and the older gradle/dependency-locks/*.lockfile. */
    public final List<Path> gradleLocks = new ArrayList<>();
    /** Python projects: requirements*.txt, pyproject.toml, Pipfile, and the lockfiles poetry.lock, uv.lock, Pipfile.lock. */
    public final List<Path> pythonProjects = new ArrayList<>();
    /** What a source scan passes over besides SKIP_DIRS: Python's caches and installed packages. */
    static final Set<String> PYTHON_SKIP = Set.of("__pycache__", "site-packages");
    private static final Pattern REQUIREMENTS = Pattern.compile("(?i)requirements.*\\.txt");
    /** What names components off-the-shelf: inventories, SBOMs, binaries, pkg-config files, vcpkg and Conan manifests. */
    public final List<Path> cotsInventories = new ArrayList<>(), sboms = new ArrayList<>(), binaries = new ArrayList<>(),
            pkgConfigs = new ArrayList<>(), vcpkgManifests = new ArrayList<>(), conanFiles = new ArrayList<>();
    /** What an installed product ships: jars (WAR, EAR), the package.json of installed npm packages, Python's metadata. */
    public final List<Path> jars = new ArrayList<>(), installedPackageJsons = new ArrayList<>(), pythonMetadata = new ArrayList<>();
    /** VEX documents (*.vex.json): what their vulnerabilities' analyses state, read in both modes; never an SBOM to scan. */
    public final List<Path> vexFiles = new ArrayList<>();

    private static final Pattern BINARY = Pattern.compile(".*\\.(dll|exe|dylib|so(\\.\\d+)*)", Pattern.CASE_INSENSITIVE);

    public static ProjectFiles find(Path root) throws IOException {
        return find(root, ScanMode.SOURCES);
    }

    /**
     * The files of a scan: the projects' manifests (SOURCES), or what an installed product ships (INSTALLED), where no
     * folder but version control's is passed over: node_modules, build, dist hold what is installed.
     */
    public static ProjectFiles find(Path root, ScanMode mode) throws IOException {
        var f = new ProjectFiles();
        boolean installed = mode == ScanMode.INSTALLED;
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (dir.equals(root)) return FileVisitResult.CONTINUE;
                String n = dir.getFileName().toString();
                // a virtual environment, whatever its name, holds pyvenv.cfg: what is installed there is not the project
                boolean skipped = installed ? VERSION_CONTROL.contains(n)
                        : SKIP_DIRS.contains(n) || n.startsWith(".") || PYTHON_SKIP.contains(n) || Files.isRegularFile(dir.resolve("pyvenv.cfg"));
                return skipped ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                String n = file.getFileName().toString();
                if (VexFile.isVex(n)) {
                    f.vexFiles.add(file);
                    return FileVisitResult.CONTINUE;
                }
                if (installed) {
                    installedFile(f, file, n);
                    return FileVisitResult.CONTINUE;
                }
                switch (n) {
                    case POM -> f.poms.add(file);
                    case "build.gradle", "build.gradle.kts" -> f.gradle.add(file);
                    case "gradle.properties" -> f.gradleProps.add(file);
                    case "gradle.lockfile" -> f.gradleLocks.add(file);
                    case "pyproject.toml", "Pipfile", "poetry.lock", "uv.lock", "Pipfile.lock" -> f.pythonProjects.add(file);
                    case PACKAGE_JSON -> f.packageJsons.add(file);
                    case "cots.csv" -> f.cotsInventories.add(file);
                    case "bom.json" -> f.sboms.add(file);
                    case "vcpkg.json" -> f.vcpkgManifests.add(file);
                    case "conanfile.txt", "conanfile.py", "conan.lock" -> f.conanFiles.add(file);
                    default -> {
                        String lower = n.toLowerCase(Locale.ROOT);
                        if (n.endsWith(".versions.toml")) f.catalogs.add(file);
                        else if (REQUIREMENTS.matcher(n).matches() || (lower.endsWith(".txt") && file.getParent() != null
                                && file.getParent().getFileName() != null && file.getParent().getFileName().toString().equals("requirements")))
                            f.pythonProjects.add(file);
                        else if (lower.endsWith(".lockfile") && file.getParent() != null && file.getParent().getFileName() != null
                                && file.getParent().getFileName().toString().equals("dependency-locks")) f.gradleLocks.add(file);
                        else if (lower.endsWith(".cots.csv")) f.cotsInventories.add(file);
                        else if (lower.endsWith(".cdx.json") || lower.endsWith(".spdx.json")) f.sboms.add(file);
                        else if (lower.endsWith(".pc")) f.pkgConfigs.add(file);
                        else if (BINARY.matcher(n).matches()) f.binaries.add(file);
                    }
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException e) { return FileVisitResult.CONTINUE; }
        });
        for (var list : List.of(f.poms, f.gradle, f.catalogs, f.gradleProps, f.gradleLocks, f.pythonProjects, f.packageJsons, f.cotsInventories, f.sboms,
                f.binaries, f.pkgConfigs, f.vcpkgManifests, f.conanFiles, f.jars, f.installedPackageJsons, f.pythonMetadata, f.vexFiles))
            Collections.sort(list);
        return f;
    }

    /** How many files of each kind were found, by their message key, in the order the reports say them. */
    public Map<String, Integer> counts(ScanMode mode) {
        var counts = new LinkedHashMap<String, Integer>();
        if (mode == ScanMode.SOURCES) {
            counts.put("files.pom", poms.size());
            counts.put("files.gradle", gradle.size());
            counts.put("files.catalogs", catalogs.size());
            counts.put("files.packageJson", packageJsons.size());
        }
        // what an installed product ships, and the Python projects, said only when there are some
        if (!jars.isEmpty()) counts.put("files.jars", jars.size());
        if (!installedPackageJsons.isEmpty()) counts.put("files.installedPackages", installedPackageJsons.size());
        if (!pythonMetadata.isEmpty()) counts.put("files.pythonPackages", pythonMetadata.size());
        if (!pythonProjects.isEmpty()) counts.put("files.pythonProjects", pythonProjects.size());
        // the files of components off-the-shelf, said only when there are some
        if (!cotsInventories.isEmpty()) counts.put("files.cotsInventories", cotsInventories.size());
        if (!sboms.isEmpty()) counts.put("files.sboms", sboms.size());
        int manifests = pkgConfigs.size() + vcpkgManifests.size() + conanFiles.size();
        if (manifests > 0) counts.put("files.manifests", manifests);
        if (!binaries.isEmpty()) counts.put("files.binaries", binaries.size());
        return counts;
    }

    /** A file of an installed product: what it ships, and what describes components off-the-shelf in both modes. */
    private static void installedFile(ProjectFiles f, Path file, String n) {
        String lower = n.toLowerCase(Locale.ROOT);
        String parent = file.getParent() == null || file.getParent().getFileName() == null ? "" : file.getParent().getFileName().toString();
        if (lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")) f.jars.add(file);
        else if (n.equals(PACKAGE_JSON) && inNodeModules(file)) f.installedPackageJsons.add(file);
        else if ((n.equals("METADATA") && parent.endsWith(".dist-info")) || (n.equals("PKG-INFO") && parent.endsWith(".egg-info"))) f.pythonMetadata.add(file);
        else if (n.equals("cots.csv") || lower.endsWith(".cots.csv")) f.cotsInventories.add(file);
        else if (n.equals("bom.json") || lower.endsWith(".cdx.json") || lower.endsWith(".spdx.json")) f.sboms.add(file);
        else if (lower.endsWith(".pc")) f.pkgConfigs.add(file);
        else if (BINARY.matcher(n).matches()) f.binaries.add(file);
    }

    /** The package.json of an installed package: node_modules/name/ or node_modules/@scope/name/. */
    private static boolean inNodeModules(Path packageJson) {
        Path dir = packageJson.getParent();
        if (dir == null || dir.getParent() == null) return false;
        Path up = dir.getParent();
        if (up.getFileName() != null && up.getFileName().toString().startsWith("@")) up = up.getParent();
        return up != null && up.getFileName() != null && up.getFileName().toString().equals(NODE_MODULES);
    }

}
