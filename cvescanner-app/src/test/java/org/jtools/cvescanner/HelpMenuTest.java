package org.jtools.cvescanner;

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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Help menu: where to download the databases, the command line's options, the preferences, the program's licence
 * and the runtime's, what the program is.
 */
class HelpMenuTest {

    @TempDir
    Path folder;

    @Test
    void theMenuHoldsTheDatabasesTheCommandLineThePreferencesTheLicencesAndAbout() {
        JMenu menu = HelpMenu.of(null, new I18nLabels(), Settings.in(folder));
        assertEquals("Help", menu.getText());
        assertEquals(List.of("Download the databases…", "Command line…", "Preferences folder…", "Licence…", "Embedded Java runtime…", "About CVEScanner…"),
                Arrays.stream(menu.getMenuComponents()).filter(JMenuItem.class::isInstance)
                        .map(item -> ((JMenuItem) item).getText()).toList());
    }

    /** The program's licence is inside it: shown with nothing else to open. */
    @Test
    void theProgramsLicenceIsReadFromTheProgram() {
        String licence = HelpMenu.licenceFile();
        assertNotNull(licence, "packed beside the classes (pom.xml)");
        assertTrue(licence.contains("Apache License") && licence.contains("Version 2.0"), licence.substring(0, 200));
        assertTrue(HelpMenu.licenceText().contains("Apache License, Version 2.0"));
    }

    /** The runtime's licence, from the runtime itself, wherever it runs: GPLv2 with the Classpath Exception. */
    @Test
    void theRuntimesLicenceIsReadFromTheRuntime() {
        String licence = HelpMenu.runtimeLicence();
        assertNotNull(licence, "java.home/legal/java.base/LICENSE");
        assertTrue(licence.contains("GNU General Public License") && licence.contains("\"CLASSPATH\" EXCEPTION"),
                licence.substring(0, 200));
        assertTrue(HelpMenu.runtimeText().contains(System.getProperty("java.runtime.version")));
    }

    /** The home page is said, to be copied: the program opens no browser. */
    @Test
    void aboutSaysTheVersionAndTheHomePage() {
        String about = HelpMenu.aboutText();
        assertTrue(about.startsWith("CVEScanner"), about);
        assertTrue(about.contains(HelpMenu.HOME_PAGE), about);
        assertTrue(about.contains("never reaches the network"), about);
    }

    /** Each database's address is said, to be copied, under the database it downloads. */
    @Test
    void theDatabasesAreSaidWithTheirAddresses() {
        String addresses = HelpMenu.databaseAddresses();
        for (String url : allAddresses()) assertTrue(addresses.contains(url), url + " in\n" + addresses);
        assertTrue(addresses.indexOf("GitHub Advisory Database") < addresses.indexOf(HelpMenu.GHSA_ZIP), addresses);
        assertTrue(addresses.indexOf("NVD") < addresses.indexOf(HelpMenu.NVD_FEEDS.getFirst()), addresses);
    }

    /**
     * The addresses are those download-databases.sh and .bat download from: the three kept in step, NVD's feed and
     * OSV.dev's ecosystem being the scripts' loop variables.
     */
    @Test
    void theAddressesAreTheDownloadScriptsOnes() throws Exception {
        Path dist = Path.of("src", "dist");
        String sh = java.nio.file.Files.readString(dist.resolve("download-databases.sh"));
        String bat = java.nio.file.Files.readString(dist.resolve("download-databases.bat"));
        for (String url : allAddresses()) {
            // the .sh's NVD loop runs over the years then "modified"
            assertTrue(sh.contains(url.replaceAll("YYYY|modified", "\\$y").replaceAll("/(Maven|npm|PyPI)/", "/\\$e/")),
                    url + " in download-databases.sh");
            assertTrue(bat.contains(url.replace("YYYY", "%%y").replaceAll("/(Maven|npm|PyPI)/", "/%%e/")), url + " in download-databases.bat");
        }
    }

    private static List<String> allAddresses() {
        var all = new java.util.ArrayList<String>(List.of(HelpMenu.GHSA_ZIP, HelpMenu.CVE_LIST_RELEASES));
        all.addAll(HelpMenu.OSV_ZIPS);
        all.addAll(HelpMenu.NVD_FEEDS);
        return all;
    }
}
