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


import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jtools.cvescanner.i18n.Phrase;
import org.jtools.cvescanner.model.Dependency;
import org.jtools.cvescanner.model.DependencyScope;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Unresolved;

public final class DependencyCollector {
    final Path root;
    public final List<Dependency> deps = new ArrayList<>();
    public final List<Unresolved> unresolved = new ArrayList<>();
    private final Set<List<Object>> seen = new HashSet<>();

    public DependencyCollector(Path root) { this.root = root; }

    public String rel(Path p) { return root.relativize(p.toAbsolutePath().normalize()).toString().replace('\\', '/'); }

    public void add(Ecosystem eco, String name, String version, Path file, DependencyScope scope, boolean approximate) {
        add(eco, name, version, rel(file), scope, approximate);
    }

    /** A dependency found in a file named as shown: a jar inside another, "app.war!/WEB-INF/lib/x.jar". */
    public void add(Ecosystem eco, String name, String version, String f, DependencyScope scope, boolean approximate) {
        add(new Dependency(eco, name, version, f, scope, approximate));
    }

    /** A dependency with the packages that bring it ("name@version", the declared one first): empty when declared, null when unknown. */
    public void add(Ecosystem eco, String name, String version, Path file, DependencyScope scope, List<String> parents) {
        add(new Dependency(eco, name, version, rel(file), scope, false, null, parents));
    }

    public void add(Dependency d) {
        if (seen.add(List.of(d.ecosystem(), d.name(), d.version(), d.file(), d.scope()))) deps.add(d);
    }

    /** A dependency the build resolves higher than declared (Gradle: the highest version asked wins): its row raised. */
    public void replaceVersion(Ecosystem eco, String name, String version, Path file, String raised) {
        String f = rel(file);
        deps.replaceAll(d -> d.ecosystem() == eco && d.name().equals(name) && d.version().equals(version) && d.file().equals(f)
                ? new Dependency(d.ecosystem(), d.name(), raised, d.file(), d.scope(), d.approximate(), d.bundle(), d.parents()) : d);
    }

    public void miss(Ecosystem eco, String name, String declared, Path file, Phrase reason) {
        miss(eco, name, declared, rel(file), reason);
    }

    public void miss(Ecosystem eco, String name, String declared, String file, Phrase reason) {
        unresolved.add(new Unresolved(eco, name, declared == null ? "" : declared, file, reason));
    }
}
