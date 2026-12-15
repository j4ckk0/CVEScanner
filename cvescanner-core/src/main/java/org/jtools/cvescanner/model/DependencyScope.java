package org.jtools.cvescanner.model;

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

import java.util.Objects;

/**
 * How a dependency comes into what is scanned: the project's own, brought by another package, or installed. The code
 * asks it these questions; the label the tables, the reports and the search show is made from it, never read back.
 */
public sealed interface DependencyScope {

    DependencyScope INSTALLED = new Installed();

    /** As the tables, the reports and findings.csv / findings.json say it: "compile", "direct (dev)", "transitive via g:a". */
    String label();

    default boolean transitive() {
        return this instanceof Transitive;
    }

    /** A lockfile's entry: "direct" for one the project declares, else "transitive"; with a qualifier such as dev or test. */
    static DependencyScope lockfile(boolean direct, String qualifier) {
        return direct ? new Direct("direct", qualifier) : new Transitive(qualifier, null);
    }

    /**
     * The project's own: declared in one of its files, or a component found in what it ships.
     *
     * @param as        the word of the file: a Maven scope (compile, test, dependencyManagement), a Gradle configuration
     *                  (implementation), a package.json section (peerDependencies), a Python section (group:dev),
     *                  "direct" in a lockfile; for a component, where it was found (sbom, inventory, conan, binary)
     * @param qualifier what the file adds, such as dev; null when nothing
     */
    record Direct(String as, String qualifier) implements DependencyScope {
        public Direct {
            Objects.requireNonNull(as);
            if (qualifier != null && qualifier.isEmpty()) qualifier = null;
        }

        public Direct(String as) {
            this(as, null);
        }

        @Override public String label() {
            return qualifier == null ? as : as + " (" + qualifier + ")";
        }
    }

    /**
     * Brought by another package.
     *
     * @param qualifier the scope it has when not the plain one: test, runtime, provided, dev; null otherwise
     * @param via       the declaration that brings it ("g:a"), when the scan walked the graph itself; null otherwise
     */
    record Transitive(String qualifier, String via) implements DependencyScope {
        public Transitive {
            if (qualifier != null && qualifier.isEmpty()) qualifier = null;
            if (via != null && via.isEmpty()) via = null;
        }

        /** The same without what brings it, which a tree already shows. */
        public Transitive withoutVia() {
            return new Transitive(qualifier, null);
        }

        @Override public String label() {
            return "transitive" + (qualifier == null ? "" : " (" + qualifier + ")") + (via == null ? "" : " via " + via);
        }
    }

    /** A package an installed product ships: no build file of the project's declares it. */
    record Installed() implements DependencyScope {
        @Override public String label() {
            return "installed";
        }
    }
}
