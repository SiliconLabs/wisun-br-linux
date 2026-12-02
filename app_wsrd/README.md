# Wi-SUN Linux Router

Implementation of a Wi-SUN FAN 1.1 Full Function Node (FFN) for Linux, with
support for LFN parenting and Mode Switch. Look and feel should be as close as
possible to `wsbrd`, see [examples/wsrd.conf](/examples/wsrd.conf) for
available configuration parameters.

Limitations:

  - No 6LoWPAN fragment transmition support.
  - No EDFE transmission support.
  - Silicon Labs vendor features available on the embedded Wi-SUN stack but
    not on `wsrd`:
    * Automatic scaling of network connection parameters
    * PAN defect, preferred PAN
    * Last gasp, first breath
    * Direct connect server
