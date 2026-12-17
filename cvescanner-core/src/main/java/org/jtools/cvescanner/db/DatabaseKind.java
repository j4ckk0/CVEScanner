package org.jtools.cvescanner.db;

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

import java.util.Arrays;
import org.jtools.cvescanner.i18n.Phrase;

/** What a database file holds, by the records found in it; said by its message key, which the index cache keeps too. */
enum DatabaseKind {
    /** GitHub's or OSV's advisories: packages, by ecosystem. */
    OSV("database.kind.osv"),
    /** The CVE List: products, by vendor and name. */
    CVE("database.kind.cve"),
    /** Advisories and CVE records in one zip. */
    BOTH("database.kind.both"),
    /** An NVD feed: products, by CPE. */
    NVD("database.kind.nvd");

    final String key;

    DatabaseKind(String key) {
        this.key = key;
    }

    /** Whether its records can say a package (Maven, npm, PyPI) is vulnerable: NVD's speak of products only. */
    boolean coversPackages() {
        return this != NVD;
    }

    /** Whether its records can say a component off-the-shelf is vulnerable: the advisories speak of packages only. */
    boolean coversComponents() {
        return this != OSV;
    }

    /** Whether its records carry what CISA says of exploitation: the CVE List's CISA-ADP container, NVD's KEV date. */
    boolean carriesExploitation() {
        return this != OSV;
    }

    Phrase phrase() {
        return Phrase.of(key);
    }

    /** The kind the index cache wrote; an unknown key throws, the cached entry then read again from its zip. */
    static DatabaseKind ofKey(String key) {
        return Arrays.stream(values()).filter(k -> k.key.equals(key)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("unknown database kind: " + key));
    }
}
