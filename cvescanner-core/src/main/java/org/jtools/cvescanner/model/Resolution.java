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


import java.nio.file.Path;

/**
 * How a scan found the dependencies its projects do not declare.
 *
 * @param mavenRepository the local Maven repository read for the poms' transitive dependencies; null when none was
 * @param gradleCache     Gradle's cache read for the builds' transitive dependencies; null when none was
 * @param gradleLocked    whether Gradle lockfiles gave the builds' versions
 * @param directOnly      whether the projects' declared dependencies only were read (ScanOptions.directOnly)
 */
public record Resolution(Path mavenRepository, Path gradleCache, boolean gradleLocked, boolean directOnly) {

    /** Nothing read beyond what the projects declare, and nothing left out. */
    public static final Resolution NONE = new Resolution(null, null, false, false);

    /** The same, the projects' indirect dependencies left out or not. */
    public Resolution withDirectOnly(boolean direct) {
        return new Resolution(mavenRepository, gradleCache, gradleLocked, direct);
    }
}
