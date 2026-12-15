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

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.Image;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.List;

/**
 * The program's icon, in the taskbar and the window's title bar in place of Java's cup: a shield with a magnifying glass
 * over it, on a blue tile. Drawn here, the program's own, at each size a desktop asks for (16 for a title bar to 256
 * for a large taskbar), so that none is a blurred scaling of another; no picture file to ship or license.
 */
final class AppIcon {

    /** The sizes Windows and Linux desktops pick among, title bars to large taskbars. */
    static final List<Integer> SIZES = List.of(16, 20, 24, 32, 40, 48, 64, 128, 256);
    /** The drawing's own units: every shape below is placed on a 256 × 256 square, then scaled. */
    private static final double UNITS = 256;
    private static final Color TILE_TOP = new Color(0x2B5C8A);
    private static final Color TILE_BOTTOM = new Color(0x1B3A5C);
    private static final Color SHIELD = new Color(0xF4F7FA);
    private static final Color LENS = new Color(0x1B3A5C);
    /** The vulnerability the glass finds. */
    private static final Color FOUND = new Color(0xE4572E);

    private AppIcon() {
    }

    /** The icon at every size of SIZES, for Window.setIconImages. */
    static List<Image> images() {
        return SIZES.stream().<Image>map(AppIcon::draw).toList();
    }

    /** The icon drawn on a size × size transparent square. */
    static BufferedImage draw(int size) {
        var image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g.scale(size / UNITS, size / UNITS);
            g.setPaint(new GradientPaint(0, 0, TILE_TOP, 0, (float) UNITS, TILE_BOTTOM));
            g.fill(new RoundRectangle2D.Double(8, 8, 240, 240, 56, 56));
            g.setColor(SHIELD);
            g.fill(shield());
            g.setColor(FOUND);
            g.fill(new Ellipse2D.Double(98, 96, 40, 40));
            g.setColor(LENS);
            g.setStroke(new BasicStroke(16, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.draw(new Ellipse2D.Double(80, 78, 76, 76));
            g.setStroke(new BasicStroke(22, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.draw(new Line2D.Double(150, 148, 178, 176));
        } finally {
            g.dispose();
        }
        return image;
    }

    /** A shield, its top rising to a point in the middle, its sides curving to a point at the bottom. */
    private static Path2D shield() {
        var path = new Path2D.Double();
        path.moveTo(128, 30);
        path.curveTo(160, 48, 186, 54, 212, 54);
        path.curveTo(214, 140, 182, 198, 128, 228);
        path.curveTo(74, 198, 42, 140, 44, 54);
        path.curveTo(70, 54, 96, 48, 128, 30);
        path.closePath();
        return path;
    }
}
