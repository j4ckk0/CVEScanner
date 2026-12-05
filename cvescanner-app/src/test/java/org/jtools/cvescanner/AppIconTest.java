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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Image;
import java.awt.image.BufferedImage;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The program's icon, without a window: one image per size a desktop asks for, drawn at that size. */
class AppIconTest {

    @Test
    void oneImagePerSizeDrawnAtThatSize() {
        List<Image> images = AppIcon.images();
        assertEquals(AppIcon.SIZES, images.stream().map(i -> i.getWidth(null)).toList());
        assertEquals(AppIcon.SIZES, images.stream().map(i -> i.getHeight(null)).toList());
    }

    /** A tile with transparent corners, as desktops show icons: painted in its middle, nothing in its very corner. */
    @Test
    void aTileWithTransparentCorners() {
        for (int size : AppIcon.SIZES) {
            BufferedImage image = AppIcon.draw(size);
            assertEquals(0, image.getRGB(0, 0) >>> 24, size + ": the corner transparent");
            assertTrue(image.getRGB(size / 2, size / 2) >>> 24 == 0xFF, size + ": the middle painted");
        }
    }
}
