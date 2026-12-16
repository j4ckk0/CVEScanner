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

/**
 * The keys of package-lock.json's "packages" (lockfile 2 and 3): the folder each package is installed in, from the
 * project's, "node_modules/a/node_modules/b"; "" for the project itself, "packages/x" for a workspace. Read by the scan
 * (NpmReader) and by the fixes (NpmDependents).
 */
public final class PackageLockKeys {
    private static final String INSTALLED = "node_modules/";

    private PackageLockKeys() {}

    /** Whether the key is an installed package's, not the project's or a workspace's. */
    public static boolean installed(String key) {
        return key.contains(INSTALLED);
    }

    /** The package a key names, by its folder: "node_modules/a/node_modules/@s/b" → "@s/b"; a workspace's key as it is. */
    public static String name(String key) {
        int at = key.lastIndexOf(INSTALLED);
        return at < 0 ? key : key.substring(at + INSTALLED.length());
    }

    /** The key of package name installed in the node_modules of the folder at this key ("" for the project's). */
    public static String under(String base, String name) {
        return (base.isEmpty() ? "" : base + "/") + INSTALLED + name;
    }
}
