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

import java.util.List;
import org.jtools.cvescanner.i18n.Phrase;

/**
 * What a scan found beside its findings, kept as data so that nothing reads it back from a message: the warnings among
 * ScanResult.warnings by where they come from, the ecosystems no database covers, how old the oldest database is.
 *
 * @param ignoreFileWarnings the ignore file's lines that could not be read: dropped when another ignore file is read
 * @param databaseWarnings   the databases' warnings (none of an ecosystem, old, empty): said again by a re-check
 * @param uncovered          the ecosystems of dependencies found that none of the databases covers, in Ecosystem's order
 * @param oldestDatabaseDays the age in days of the oldest database over the age limit; null when none is
 * @param mavenUnchecked     what Maven's transitive resolution could not follow: poms missing, versions unresolved
 * @param gradleUnchecked    the same for Gradle's
 * @param exploitationData   whether a database read carries what CISA says of exploitation (the CVE List, NVD's feeds):
 *                           without one, a finding not said exploited is not known either way
 */
public record ScanFacts(List<Phrase> ignoreFileWarnings, List<Phrase> databaseWarnings, List<Ecosystem> uncovered,
                        Long oldestDatabaseDays, List<Phrase> mavenUnchecked, List<Phrase> gradleUnchecked,
                        boolean exploitationData) {

    public static final ScanFacts NONE = new ScanFacts(List.of(), List.of(), List.of(), null, List.of(), List.of(), false);

    public ScanFacts {
        ignoreFileWarnings = List.copyOf(ignoreFileWarnings);
        databaseWarnings = List.copyOf(databaseWarnings);
        uncovered = List.copyOf(uncovered);
        mavenUnchecked = List.copyOf(mavenUnchecked);
        gradleUnchecked = List.copyOf(gradleUnchecked);
    }
}
