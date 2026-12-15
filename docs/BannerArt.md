# ProxyProtect-Claude 仪表盘插画

## 文学少女

六张插画由内置图像生成工具分别绘制。唯一的角色参考为用户提供的《claude-文学少女.png》。程序只嵌入新插画，离线加载。状态、原因和按钮由桌面程序绘制。

| 状态与场景 | 源文件 |
| --- | --- |
| 待确认 · 雨窗边思考 | [Unknown.png](../src/Desktop/Artwork/Unknown.png) |
| 节点验证中 · 站务员核对车票，少女在检票口等候 | [Switching.png](../src/Desktop/Artwork/Switching.png) |
| 已保护 · 树荫下阅读 | [Protected.png](../src/Desktop/Artwork/Protected.png) |
| 自动阻断 · 交警背对镜头，抬手示意少女停下 | [Blocked.png](../src/Desktop/Artwork/Blocked.png) |
| 手动阻断 · 咖啡馆茶歇 | [Manual.png](../src/Desktop/Artwork/Manual.png) |
| 隔离测试 · 观察压花 | [Audit.png](../src/Desktop/Artwork/Audit.png) |

## 生成提示词

节点验证中和自动阻断各自使用下方的完整提示词。其他四张图使用通用段、一个换行和对应的场景段。

### 通用段

```text
Use case: illustration-story. Draw ONE new panoramic 2:1 wide horizontal full-bleed illustration, a slice-of-life scene from a beautifully illustrated Japanese light novel. Use only the attached literary girl model sheet as the definitive design. Match its large portrait: the same young woman, gentle round face, big honey-amber eyes, layered wavy shoulder-length burnt-orange hair with flicked-out ends, small curved strand over her head, distinctive solid orange 8-spoke asterisk hair clip on the viewer's RIGHT side of her bangs, terracotta knitted cardigan, white collared shirt and dark chocolate ribbon bow. Faithfully match the warm linework, detailed hair, elegant anime cel shading and soft painted textures. Everyday life in a real contemporary town. Quiet, candid and human. Natural light, restful muted colors, real materials. NO fantasy, magic, sparkles, floating objects, futuristic elements, screens, holograms, icons, graphic overlays or artificial glow.
Composition for a wide cropped application header: large close-up from the chest up with her face centered at x=68%, y=45%. Show her whole head including hair clip and a little space above. Face, eyes, hands and important props in the right 62% of the frame. Keep the leftmost 30% naturally very dark, softly out of focus and quiet with continuous deep shadow blending into the setting. Illustrate a real environment to the edges. Only one person. No panels or margins, no model sheet, no readable writing, no captions, numbers, UI or watermark.
```

### 待确认 · 雨窗边思考

```text
On a rainy overcast afternoon she sits by a rain-streaked window in a small bookshop. She slightly tilts her head with her index finger resting thoughtfully just below her lower lip as in the lower portrait on the reference. Her open amber eyes look up to the left, brows raised in mild uncertainty as she considers what to do. Her brown book rests closed below. Blurred blue-grey tile rooftops and raindrops on the glass behind her, the doorframe in deep slate blue shadow on the far left. Cool natural window light, warm skin tones, a quiet, questioning pause.
```

### 节点验证中 · 站务员核对车票，少女在检票口等候（完整提示词）

```text
Use case: illustration-story. Draw ONE new panoramic 2:1 wide horizontal full-bleed illustration, a slice-of-life scene from a beautifully illustrated Japanese light novel. Use only the attached literary girl model sheet as the definitive design. Match its large portrait: the same young woman, gentle round face, big honey-amber eyes, layered wavy shoulder-length burnt-orange hair with flicked-out ends, small curved strand over her head, distinctive solid orange 8-spoke asterisk hair clip on the viewer's RIGHT side of her bangs, terracotta knitted cardigan, white collared shirt and dark chocolate ribbon bow. Faithfully match the warm linework, detailed hair, elegant anime cel shading and soft painted textures. Everyday life in a real contemporary town. Quiet, candid and human. Natural light, restful muted colors, real materials. NO fantasy, magic, sparkles, floating objects, futuristic elements, screens, holograms, icons, graphic overlays or artificial glow.
Tell the story "please wait while your route is being verified" through an unmistakable everyday ticket inspection at the entrance to a small old Japanese railway station. Viewer is the station attendant checking the girl's ticket, looking across a wooden ticket gate toward her. Tight cinematic composition from the attendant's point of view. ONLY his white cotton gloved hand with a navy uniform sleeve cuff enters at the lower left of the action, holding up a single LARGE cream train ticket for inspection, in sharp focus near x=54%, y=60%, directly between us and the girl. The landscape paper ticket should be about one fifth of the whole canvas width. Show its front clearly, a teal border, two side notches, a vertical perforation, and a big plain dark teal front-view train pictogram printed on the paper, very legible even in thumbnail size. No text on the ticket. Show the ticket check in progress, no stamp of approval yet.
The reference girl stands still at the gate waiting expectantly, close chest-up portrait, her face centered at x=77%, y=40%. Clear three-quarter front view with both eyes open, looking attentively down and left at the ticket with slightly raised brows, lips gently closed, quietly patient. Her hands hug her CLOSED brown book with orange asterisk and yellow page tabs to her chest. She is not reading. Hair clip fully visible, a little headroom. Her face and the inspector's ticket are the two visual focal points. Only the girl and the attendant's hand visible.
Backdrop clearly conveys a rail platform. Muted blue-green painted steel pillars, the front of a teal and cream commuter train waiting on the tracks in soft focus behind the ticket, round station clock with two hands and simple tick marks above it. Soft cool morning light, warm copper hair. This is a temporary routine check in a calm, welcoming setting. Wide 2:1 banner. Keep the leftmost 35% of the image very dark quiet deep petrol teal natural shadow from the ticket booth fading smoothly into the station scene, with all storytelling elements to the RIGHT of this. Artwork runs to all edges. No legible writing, no numbers or letters, no caption, no panel, no model sheet, no watermark. No electronics, screens, magic, floating graphics, traffic lights or police.
```

### 已保护 · 树荫下阅读

```text
A peaceful morning at a wooden reading bench in a leafy garden courtyard. She looks up from her open brown hardcover with yellow page tabs, smiling happily with both eyes closed and a bright relaxed smile, as if to say everything is fine. The open book with a small orange eight-spoke asterisk stamped on its cover is visible at the bottom, held close. Soft green leaves, deep pine-green shade at left and warm sun filtering through the canopy onto her hair. A natural breeze stirs a few waves of hair. Intimate, reassuring and sunny.
```

### 自动阻断 · 交警背对镜头，抬手示意少女停下（完整提示词）

```text
Use case: illustration-story. Draw ONE new panoramic 2:1 wide horizontal full-bleed illustration, a slice-of-life scene from a beautifully illustrated Japanese light novel. Use only the attached literary girl model sheet as the definitive design. Match its large portrait: the same young woman, gentle round face, big honey-amber eyes, layered wavy shoulder-length burnt-orange hair with flicked-out ends, small curved strand over her head, distinctive solid orange 8-spoke asterisk hair clip on the viewer's RIGHT side of her bangs, terracotta knitted cardigan, white collared shirt and dark chocolate ribbon bow. Faithfully match the warm linework, detailed hair, elegant anime cel shading and soft painted textures. Everyday life in a real contemporary town. Quiet, candid and human. Natural light, restful muted colors, real materials. NO fantasy, magic, sparkles, floating objects, futuristic elements, screens, holograms, icons, graphic overlays or artificial glow.
A clear everyday traffic stop at a neighborhood pedestrian crossing in Japan in autumn, with exactly TWO people. Close over-the-shoulder shot from BEHIND a traffic policeman. He is the one who gives a stop signal to the young woman. She has stopped walking and looks at him.
In the center foreground at x=45%, show ONLY the BACK of the policeman's head and his navy blue uniformed shoulders, wearing a recognizable navy traffic police peaked cap with a broad pale band, short dark hair, epaulettes and reflective straps on his back. He faces away from the viewer toward the woman. The policeman's RIGHT arm in a navy sleeve is bent up and ends in a single white-gloved hand held upright between them at x=59%, fingers straight together pointing up, palm toward the woman, BACK of glove toward the viewer. The white glove and its connection to his navy sleeve must be clearly visible separate from the woman's silhouette. His face is hidden. He remains a secondary figure, somewhat in shadow.
On the right, the literary girl from the reference is the MAIN focus in a large chest-up FRONT VIEW. Her entire face is clearly visible, face center x=79%, y=40%. She faces directly toward the camera with both eyes visible, gaze slightly toward the officer. Her expression is mildly surprised and attentive, eyebrows raised, lips slightly parted. She hugs a closed chestnut brown hardcover with a small orange asterisk and yellow paper tabs to her chest with BOTH of her hands resting low on the book. Her arms stay down. Keep her face, hair clip and book unobstructed.
Composition for a wide cropped application header: keep the leftmost 30% quiet, very dark, softly out-of-focus burgundy-brown shadow with no subjects. Group BOTH people toward the right two thirds of the wide frame. Sun through red maple leaves, a small red pedestrian signal in the background, warm late-afternoon light on her hair and rim of his cap. Everyday street, calm and protective mood. No other people, no readable text even on the uniform, no letters or numbers, no watermark, no UI, no frames or panels. No screen or magical effects.
```

### 手动阻断 · 咖啡馆茶歇

```text
A deliberate afternoon break in a cozy neighborhood cafe. In gentle three-quarter profile facing left, eyes softly closed, she savors a sip from a simple ivory porcelain teacup with one thin caramel stripe, with both hands naturally warming the cup. Her closed brown book with a yellow bookmark sits below on the wooden counter beside a little plate of butter biscuits. Amber sunlight on her hair, warm honey and cinnamon tones, soft deep walnut shadow to the left, a linen curtain at the right. A sense of pausing to rest, completely at ease.
```

### 隔离测试 · 观察压花

```text
At a quiet natural history reading table she is examining a pressed purple pansy in her herbarium scrapbook with a small round brass-rimmed handheld magnifying glass. She leans in curiously with one eye slightly squinting, one bright amber eye visible through the clear lens, holding the magnifier by its wooden handle close to her cheek. A single real pressed violet on cream paper in the foreground at x=47%, a few out-of-focus lilac flowers in a ceramic vase at the back. Soft muted plum and lavender shadows to the left, diffuse daylight. A real-world lesson in careful observation.
```
