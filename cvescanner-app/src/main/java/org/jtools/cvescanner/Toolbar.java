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

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import org.jtools.cvescanner.analysis.AnalysisFile;
import org.jtools.cvescanner.cli.Options;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.model.ScanMode;

/**
 * The rows above the findings: the folder (or an analysis file) with Scan and Export, the databases, what a scan reads,
 * the ignore file, the VEX documents. From the first scan the rows below the folder's can be collapsed, for the session.
 */
final class Toolbar {

    /** What the toolbar's buttons and field ask of the window. */
    interface Host {
        void scan();

        void export();

        /** ▴ / ▾ clicked: the settings collapsed or shown again. */
        void collapsedChanged();

        /** The folder field's text changed. */
        void fieldChanged();
    }

    private final Component owner;
    private final DatabaseChoice databases;
    private final JPanel rows = new JPanel(new GridBagLayout());
    private final JTextField field = new JTextField(40);
    private final JButton scanButton = new JButton();
    private final JButton exportButton = new JButton();
    /** What a scan reads: source projects, or an installed product from its binaries. */
    private final JComboBox<Choice<ScanMode>> scanModeCombo = new JComboBox<>(List.of(
            new Choice<>("toolbar.scanMode.sources", ScanMode.SOURCES), new Choice<>("toolbar.scanMode.installed", ScanMode.INSTALLED))
            .toArray(Choice[]::new));
    /** A scan of the declared dependencies only (--direct-only): for source projects; an installed product has none. */
    private final JCheckBox directOnlyBox = new JCheckBox();
    private final JButton collapseButton = new JButton();
    /** Apply fixes: on the databases' row, or beside Export when the settings are collapsed. */
    private final JButton fixButton;
    /** The rows below the folder's (the databases, what a scan reads), hidden when the settings are collapsed. */
    private final List<Component> collapsible = new ArrayList<>();
    /** The ignore file's and the VEX documents' rows: expert mode's, hidden too when the settings are collapsed. */
    private final List<Component> expertRows = new ArrayList<>();
    /**
     * The settings collapsed to the folder's row from the first scan, the room left to the tables and the details: so at
     * each start, whatever was chosen before; ▾ shows them again for the session.
     */
    private boolean collapsed = true;

    Toolbar(Component owner, I18nLabels labels, Settings settings, Options opts, Host host, RecentFolders recentFolders,
            DatabaseChoice databases, IgnoreActions ignoreActions, VexDocuments vexDocuments, JButton fixButton) {
        this.owner = owner;
        this.databases = databases;
        this.fixButton = fixButton;
        nameForTests();
        field.setText(opts.fromAnalysis != null ? opts.fromAnalysis.toString() : startFolder(opts, settings).toString());
        field.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { host.fieldChanged(); }
            public void removeUpdate(DocumentEvent e) { host.fieldChanged(); }
            public void changedUpdate(DocumentEvent e) { host.fieldChanged(); }
        });
        rows.setBorder(BorderFactory.createEmptyBorder(12, 14, 8, 14));
        var browse = labels.text(new JButton(), "toolbar.browse");
        browse.addActionListener(_ -> chooseFolder());
        labels.text(scanButton, "toolbar.scan");
        scanButton.addActionListener(_ -> host.scan());
        scanButton.setFont(scanButton.getFont().deriveFont(Font.BOLD));
        labels.text(exportButton, "toolbar.export");
        exportButton.addActionListener(_ -> host.export());
        exportButton.setEnabled(false);

        var c = new GridBagConstraints();
        c.insets = new Insets(5, 6, 5, 6);
        c.anchor = GridBagConstraints.WEST;
        c.gridy = 0;
        c.gridx = 0;
        rows.add(labels.text(new JLabel(), "toolbar.folder"), c);
        c.gridx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1;
        var folder = new JPanel(new BorderLayout(4, 0));
        folder.add(field, BorderLayout.CENTER);
        folder.add(recentFolders.button(), BorderLayout.EAST);
        rows.add(folder, c);
        c.fill = GridBagConstraints.NONE;
        c.weightx = 0;
        c.gridx = 2;
        rows.add(browse, c);
        c.gridx = 3;
        rows.add(scanButton, c);
        c.gridx = 4;
        rows.add(exportButton, c);
        c.gridx = 6;
        collapseButton.addActionListener(_ -> {
            collapsed = !collapsed;
            host.collapsedChanged();
        });
        labels.on(() -> collapseButton.setToolTipText(I18n.text(collapsed ? "toolbar.expand" : "toolbar.collapse")));
        rows.add(collapseButton, c);

        c.gridy = 1;
        int before = rows.getComponentCount();
        databases.addRow(rows, c);
        collapsible.addAll(List.of(rows.getComponents()).subList(before, rows.getComponentCount()));
        c.gridx = 4;
        rows.add(fixButton, c);

        // what a scan reads, on a row of its own: the rows below it are expert mode's only
        c.gridy = 2;
        c.gridx = 0;
        rows.add(labels.text(new JLabel(), "toolbar.scanMode"), c);
        var scanKind = new JPanel();
        scanKind.setLayout(new BoxLayout(scanKind, BoxLayout.X_AXIS));
        scanKind.add(scanModeCombo);
        scanKind.add(Box.createHorizontalStrut(16));
        scanKind.add(directOnlyBox);
        c.gridx = 1;
        rows.add(scanKind, c);
        collapsible.addAll(List.of(rows.getComponents()).subList(rows.getComponentCount() - 2, rows.getComponentCount()));
        labels.tip(scanModeCombo, "toolbar.scanMode.tip");
        boolean installed = opts.installed || settings.get(Settings.SCAN_MODE, "SOURCES").equals(ScanMode.INSTALLED.name());
        scanModeCombo.setSelectedIndex(installed ? 1 : 0);
        scanModeCombo.addActionListener(_ -> {
            settings.set(Settings.SCAN_MODE, scanMode().name());
            directOnlyBox.setEnabled(scanMode() == ScanMode.SOURCES);
        });
        labels.on(scanModeCombo::repaint);   // its choices are said from data, in the language chosen
        c.gridy = 3;
        before = rows.getComponentCount();
        ignoreActions.addRow(rows, c);
        c.gridy = 4;
        vexDocuments.addRow(rows, c);
        expertRows.addAll(List.of(rows.getComponents()).subList(before, rows.getComponentCount()));
        labels.text(directOnlyBox, "toolbar.directOnly");
        labels.tip(directOnlyBox, "toolbar.directOnly.tip");
        directOnlyBox.setSelected(opts.directOnly || settings.directOnly());
        directOnlyBox.setEnabled(scanMode() == ScanMode.SOURCES);
        directOnlyBox.addActionListener(_ -> settings.set(Settings.DIRECT_ONLY, String.valueOf(directOnlyBox.isSelected())));
    }

    /** The components the window test (WindowDriver) looks up, by a name no language changes. */
    private void nameForTests() {
        scanButton.setName("scan");
        field.setName("folder");
        scanModeCombo.setName("scanMode");
        directOnlyBox.setName("directOnly");
        collapseButton.setName("collapseSettings");
    }

    JPanel panel() {
        return rows;
    }

    /** Scan, the button Enter presses. */
    JButton scanButton() {
        return scanButton;
    }

    // ------------------------------------------------------------------------------------ the folder field
    /** The folder the window opens on: the command line's, else the one analyzed last (Settings), else the working one. */
    private static Path startFolder(Options opts, Settings settings) {
        if (!opts.dirGiven) {
            String last = settings.get(Settings.LAST_FOLDER, "");
            try {
                if (!last.isBlank() && Files.isDirectory(Path.of(last))) return Path.of(last);
            } catch (InvalidPathException _) {
                // a path of another system: the working folder
            }
        }
        return opts.scanDir.toAbsolutePath().normalize();
    }

    /** The path in the folder field: a folder to scan, or an analysis file. */
    Path fieldPath() {
        return Path.of(field.getText().strip());
    }

    void setFieldPath(Path p) {
        field.setText(p.toString());
    }

    /** Whether the folder field names an analysis file (AnalysisFile) rather than a folder. */
    boolean analysisInField() {
        try {
            return AnalysisFile.named(fieldPath());
        } catch (InvalidPathException _) {
            return false;
        }
    }

    private void chooseFolder() {
        var chooser = new JFileChooser(field.getText());
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle(I18n.text("folder.chooser.title"));
        if (chooser.showOpenDialog(owner) == JFileChooser.APPROVE_OPTION) field.setText(chooser.getSelectedFile().getAbsolutePath());
    }

    // ------------------------------------------------------------------------------------ what a scan reads
    ScanMode scanMode() {
        return scanModeCombo.getSelectedItem() instanceof Choice<?> choice ? (ScanMode) choice.value() : ScanMode.SOURCES;
    }

    boolean directOnly() {
        return directOnlyBox.isSelected();
    }

    // ------------------------------------------------------------------------------------ what it shows
    /**
     * Scan only once there is a folder to analyze and a database to read: the field missing one outlined in red, the
     * button saying why. Returns whether a scan is ready, busy or not.
     */
    boolean updateReady(boolean busy) {
        boolean analysis = analysisInField();
        boolean folder;
        try {
            folder = analysis ? Files.isRegularFile(fieldPath()) : !field.getText().isBlank() && Files.isDirectory(fieldPath());
        } catch (InvalidPathException _) {
            folder = false;
        }
        boolean database = !databases.files().isEmpty();
        field.putClientProperty("JComponent.outline", folder ? null : "error");
        databases.outline(!database);
        boolean ready = folder && database;
        // an analysis file in the field: Scan matches its dependencies again, with the databases chosen here
        scanButton.setText(I18n.text(analysis ? "toolbar.recheck" : "toolbar.scan"));
        scanButton.setEnabled(!busy && ready);
        scanButton.setToolTipText(!ready ? I18n.text("toolbar.scan.needs") : analysis ? I18n.text("toolbar.recheck.tip") : null);
        scanModeCombo.setEnabled(!analysis);
        return ready;
    }

    void exportEnabled(boolean on) {
        exportButton.setEnabled(on);
    }

    /** Whether the settings are collapsed to the folder's row: never before the first scan, the folder and database to choose. */
    boolean settingsHidden(boolean scanned) {
        return collapsed && scanned;
    }

    /**
     * The rows shown: the folder's always; the others unless collapsed, the ignore file and the VEX documents in expert
     * mode only. The one place the rows' visibility is set: the parts in them only say what a scan reads.
     */
    void show(boolean scanned, boolean expert) {
        boolean hidden = settingsHidden(scanned);
        collapsible.forEach(c -> c.setVisible(!hidden));
        expertRows.forEach(c -> c.setVisible(expert && !hidden));
        collapseButton.setVisible(scanned);
        collapseButton.setText(hidden ? "▾" : "▴");
        collapseButton.setToolTipText(I18n.text(hidden ? "toolbar.expand" : "toolbar.collapse"));
        var fix = new GridBagConstraints();
        fix.insets = new Insets(5, 6, 5, 6);
        fix.anchor = GridBagConstraints.WEST;
        fix.gridx = hidden ? 5 : 4;   // beside Export on the folder's row, else below it
        fix.gridy = hidden ? 0 : 1;
        ((GridBagLayout) rows.getLayout()).setConstraints(fixButton, fix);
    }
}
