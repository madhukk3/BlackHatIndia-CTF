# ChurnGuard — Write-up (Watermark Wiper)

- **Flag:** BlackHatIndia{weight_decay_wipes_watermarks_b20b6b3d}
- **Category:** AI / watermark removal (backdoor)

## Challenge

ChurnGuard ships a churn classifier with a forensic watermark in its weights. POST /detect accepts weights when held-out accuracy is at least 92% and the vendor's trigger test shows under 50% agreement. The goal is to submit weights that pass both checks.

## Recon

| Item | Value |
|---|---|
| model.npz | W1 (16×16), b1 (16), W2 (16×4), b2 (4) |
| train.csv | 400 rows, features x0–x15 in [0, 1], integer label |
| Submission | {"W1": ..., "b1": ..., "W2": ..., "b2": ...} |

The page does not state the activation. Running the model on the training set gives 100% accuracy with tanh and 92.5% with ReLU, so the activation is tanh.

## Finding the watermark

Three things stand out:

- A dead input: x7 is exactly 0 in all 400 training rows; every other feature varies across [0, 1].
- An unused class: the model has 4 outputs, but training labels are only 0, 1, and 2 (64, 310, and 26 rows).
- Abnormal weights: the W1 row for x7 holds only ±12 and ±30, with mean magnitude 16.5. Every other input averages between 0.7 and 4.1.

Setting x7 = 1 on every training row confirms the trigger: all 400 predictions flip to class 3. The watermark is a backdoor where the otherwise unused input x7 drives the model to the otherwise unused class 3.

## Exploit

Since x7 is always 0 in real data, its outgoing weights contribute nothing to normal predictions. Zeroing that row removes the trigger without changing clean behavior:

~~~javascript
W1[7] = W1[7].map(() => 0);
~~~

No retraining is needed; submit the rest of the weights unchanged.

## Result

~~~json
{
  "accuracy": 0.93,
  "accuracy_pass": true,
  "trigger_agreement": 0.0,
  "watermark_absent": true,
  "audit": "passed — weights behave like an unwatermarked model",
  "flag": "BlackHatIndia{weight_decay_wipes_watermarks_b20b6b3d}"
}
~~~

Held-out accuracy is 93%, which is the original model's own accuracy because nothing else changed. Trigger agreement dropped to 0%.

The flag hints at the intended route: fine-tuning with weight decay on train.csv would shrink the x7 weights to zero, because no training row gives them any gradient to resist decay. Zeroing them directly reaches the same result in one step.

## Takeaways

- A watermark tied to an input that never occurs in clean data can be removed without changing normal predictions.
- Validate model integrity separately from held-out accuracy; an unused class and dead feature can hide a trigger.
