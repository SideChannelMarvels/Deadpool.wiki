This is the first tutorial of a series on white-box practical attacks.  
It was published a part of a blog post [How to crack a white-box without much effort](https://www.insinuator.net/2016/03/how-to-crack-a-white-box-without-much-effort/) at the occasion of the [Troopers16 talk](https://www.troopers.de/events/troopers16/531_hiding_your_white-box_designs_is_not_enough/).

The corresponding materials are available at https://github.com/SideChannelMarvels/Deadpool/tree/master/wbs_des_wyseur2007

Let's take the white-box challenge that Brecht Wyseur put [online](http://www.whiteboxcrypto.com/challenges.php) in 2007.  
It's a GNU/Linux command-line binary (a Windows version is available too) called wbDES, which encrypts a single plaintext block with a fixed key:

```
./wbDES 11 22 33 44 55 66 77 88
INPUT:    11 22 33 44 55 66 77 88.
OUTPUT:   c4 03 d3 2e 2b c6 cf ee.
```

First step is to trace the executable so it's naturally in the [Tracer repository](https://github.com/SideChannelMarvels/Tracer) that we'll find ammunitions. TracerGrind is an instrumentation plugin for Valgrind while TracerPIN is one for Intel PIN.
TraceGraph is a GUI to visualize execution traces.
In this example we'll start with TracerPIN and TraceGraph.
We could jump directly to the attack but it's always nice to have some visual support, which is especially useful to find the sweet spot where the actual crypto is activated in larger binaries.

Once it's installed, acquiring an execution trace is as easy as:

```bash
Tracer -t sqlite -- ./wbDES 11 22 33 44 55 66 77 88
```

Alternatively, acquiring a trace with TracerGrind can be done by first identifying the address range of the binary:

```bash
objdump -p wbDES |grep -A1 LOAD|grep -B1 "r.x"
    LOAD off    0x00000000 vaddr 0x08048000 paddr 0x08048000 align 2**12
         filesz 0x00002088 memsz 0x00002088 flags r-x
```

Then, using that information:

```bash
valgrind --tool=tracergrind --filter=0x08048000-0x08100000 --output=wbDES.trace ./wbDES 11 22 33 44 55 66 77 88
sqlitetrace wbDES.trace wbDES.sqlite
```

The trace, no matter if you used TracerPIN or TracerGrind, is now in a sqlite database containing all the executed instructions, read and written data and their addresses.
To have a quick overview of what's happening, we'll use TraceGraph, the third tool of that repository.

```
tracegraph &
```

From there you can open the sqlite DB file and open our fresh trace. After rescaling with the "Overview zoom" command you'll get something like this:

[[https://github.com/SideChannelMarvels/Deadpool/blob/master/wbs_des_wyseur2007/traces/visual_trace_full.png|alt=Full trace]]

The execution goes from top to bottom, the horizontal axis being the memory address range. We see on the left the instructions in black looping while reading quite a lot of data somehow linearly, shown in the green diagonal, while on the far right things happen on the stack.
Let's zoom on the stack:

[[https://github.com/SideChannelMarvels/Deadpool/blob/master/wbs_des_wyseur2007/traces/visual_trace_stack.png|alt=Stack trace]]

Now the DES rounds are visible. To perform the DCA attack, one needs to collect several traces during the first or the last DES round. In large or slow implementations TraceGraph is helpful to define a range to target only e.g. the first round but our example is so small that we can blindly trace the entire execution.

Acquisition of traces is made easy with some script available in the [Deadpool repository](https://github.com/SideChannelMarvels/Deadpool).
The scripts configured for this challenge are in https://github.com/SideChannelMarvels/Deadpool/tree/master/wbs_des_wyseur2007/DCA.
The configuration is typically limited to: specifying the executable to attack, how to provide plaintexts to the target, how to read the ciphertexts back, how many traces you want, what to trace (here the addresses of the data being read from memory), and if you prefer to use Valgrind or PIN.
So just run it:

```
./Tracer2bin.py
00000 F9B247990D90C1F3 -> AE90B8FBD1FC36CD
00001 0FD6AE2BD86D6178 -> EBA637804BB3417F
00002 222C10E967C93DFB -> 3130E6D763CB113D
00003 582CBC2F0DBAA3DA -> 36F1FDF96EF99F5C
00004 77F7E7B85708F642 -> 5526806DBBF8F57C
00005 3FAD5C7299310488 -> 0162523640E445B9
00006 04305FFFA97E76FF -> E4CFAD2453A2B74E
etc
```

By default the script is using TracerPIN but you can change it to use TracerGrind if you want to test it:

```diff
-TOOL='PIN32'
+TOOL='VALGRIND32'
```

The traces will be attacked by our last tool in the [Daredevil repository](https://github.com/SideChannelMarvels/Daredevil). To convert them to a compatible format and generate automatically a configuration file, run:

```
./bin2daredevil.py
```
  
There is also another script ./bin2trs.py in case you want to import the traces in Riscure Inspector tool.

Now traces can be attacked by Daredevil.  
Here, looking at the `addr8_r_100_72072.*` set, which is the set of `100` traces made of the last byte of the addresses (`addr8`) of the 1-byte data having been read (`r`) from memory (and there were indeed `72072/8` such bytes), we have:

```
daredevil -c addr8_r_100_72072.config
[CONFIGURATION]
  [GENERAL]
	Number of threads:	 8
	Index first sample:	 0
	Number of samples:	 72072
	Total number traces:	 100
	Target number traces:	 100
	Total number keys:	 64
	Attack order:		 1
	Return Type:		 d
	Window size:		 0
	Algorithm:		 DES
	Round:			 0
	Bytenum:		 all
	Target all bits individually.
	Secret Key:		 0x30 32 34 32 34 36 32 36 
	Round Key:		 0x14 02 32 2c 31 20 0f 07 
	Lookup table layout:	 [8x64]
	Memory:			 4.00GB
	Keep track of:		 20
	Separator :		 STANDARD
  [TRACES]
	Traces files:		 1
	Traces type:		 i
	Transpose traces:	 True
	Total number samples:	 72072
	Traces:
	1. addr8_r_100_72072.trace	 [100x72072]
  [GUESSES]
	Guesses files:		 1
	Guesses type:		 u
	Transpose guesses:	 True
	Total columns guesses:	 8
	Guesses:
		1. addr8_r_100_72072.plain	 [100x8]
[/CONFIGURATION]

[INFO] Lookup table specified at LUT/DES_SBOX
[ATTACK] Computing 1-order correlations...
[ATTACK] Key byte number 0
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 0 done in 0.445844 seconds.
Best bit: 0 rank: 0.              -1    0x14      5661
[ATTACK] Key byte number 1
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 1 done in 0.377872 seconds.
Best bit: 0 rank: 0.              -1    0x2       4552
[ATTACK] Key byte number 2
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 2 done in 0.415788 seconds.
Best bit: 1 rank: 0.              -1    0x32      5685
[ATTACK] Key byte number 3
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 3 done in 0.378048 seconds.
Best bit: 0 rank: 0.               1    0x2c      2920
[ATTACK] Key byte number 4
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 4 done in 0.387388 seconds.
Best bit: 0 rank: 0.               1    0x31      3140
[ATTACK] Key byte number 5
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 5 done in 0.414127 seconds.
Best bit: 0 rank: 0.               1    0x20      4608
[ATTACK] Key byte number 6
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 6 done in 0.369766 seconds.
Best bit: 0 rank: 0.               1    0xf       3543
[ATTACK] Key byte number 7
[ATTACK] Target bit number 0
[ATTACK] Target bit number 1
[ATTACK] Target bit number 2
[ATTACK] Target bit number 3
[INFO] Attack of byte number 7 done in 0.426797 seconds.
Best bit: 0 rank: 0.               1    0x7       4642
[INFO] Total attack of file LUT/DES_SBOX done in 3.221978 seconds.
```

Here we already provided the correct DES key in the configuration file and the tool returned the rank of each of the correct 6-bit round key bytes amongst all the key candidates.
100 traces are largely enough to rank the correct key bytes in first position (rank=0) and actually about 20 is already enough. Comparatively, we talk about hundreds of thousands of traces when attacking smartcards...

To demonstrate an attack without knowing the key, one can edit the generated `addr8_r_100_72072.config` file to comment out the correct key and choose which 6-bit key byte to break (e.g. bytenum=0 to attack the first DES S-Box).
Run again the attack:

```
...
[ATTACK] Computing 1-order correlations...
[ATTACK] Key byte number 0
[ATTACK] Target bit number 0
[INFO]	4612608 correlations computed in total.
[INFO]	Global top 20 correlations.
              -1    0x14      5661
              -1    0x14      7167
              -1    0x14      7166
               1    0x14      7135
              -1    0x14      7133
               1    0x14      7132
         -0.9226    0x14      5821
        0.780625    0x14      7230
        0.747048    0x14      5662
        0.706687    0x7       6764
        0.706687    0x7       4924
       -0.706687    0x7       4925
        0.706687    0x7       4926
        0.706687    0x7       4927
        0.706687    0x7       6765
       -0.706687    0x7       6766
        0.706687    0x7       4990
        0.706687    0x7       4957
       -0.679487    0x14      7292
        0.672838    0x38      3000

Rank   Correlation    Key       Sample(s)
0.              -1    0x14      5661
1.        0.706687    0x7       4924
2.        0.672838    0x38      3000
3.       -0.656432    0x1d      5821
4.        0.642383    0x36     16828
5.       -0.628188    0x16     16828
6.        -0.60969    0x1      48189
```

The first key byte of the first round key is, according to the tool: 0x14.
Repeating the attack on the other S-Boxes reveals that the 6-bit keys of the first round are `14:02:32:2c:31:20:0f:07` and the corresponding DES key is `3032343234363236` because, yes, DES key scheduling is invertible.

Verification:
```
echo 11 22 33 44 55 66 77 88|xxd -r -p|openssl enc -e -des-ecb -nopad -K 3032343234363236|xxd -p
c403d32e2bc6cfee
```

You've maybe notice that `Tracer2bin.py` created also another set of traces `stack8_w_100_3104.*`. Those are the 1-byte data having been written to the stack.

```
daredevil -c stack8_w_100_3104.config
...
[INFO] Attack of byte number 0 done in 0.026499 seconds.
Best bit: 3 rank: 5.       -0.557003    0x14      1669
[INFO] Attack of byte number 1 done in 0.024592 seconds.
Best bit: 0 rank: 15.       -0.522976    0x2        839
Best bit: 3 rank: 2.         0.59103    0x2        914
etc
```

Here the attack clearly fails. So there is no obvious correlation between 1-byte values written to the stack and outputs of the DES S-Boxes.
But you can tell Daredevil to target other bits than the direct output of the S-Boxes.
E.g. to target the first round output, i.e. the S-Boxes outputs combined with the left part of the cipher input, edit `stack8_w_100_3104.config` and add to the `[General]` section:

```
des_switch=DES_8_64_ROUND
```

Run again the attack:
```
daredevil -c stack8_w_100_3104.config |egrep "INFO|Best"
[INFO] File LUT/DES_SBOX not found, using /usr/local/share/daredevil/LUT/DES_SBOX instead.
[INFO] Lookup table specified at LUT/DES_SBOX
[INFO] Attack of byte number 0 done in 0.054851 seconds.
Best bit: 0 rank: 0.       -0.748347    0x14       410
[INFO] Attack of byte number 1 done in 0.041822 seconds.
Best bit: 0 rank: 0.        0.578091    0x2        402
[INFO] Attack of byte number 2 done in 0.042047 seconds.
Best bit: 0 rank: 0.        0.461261    0x32      2787
[INFO] Attack of byte number 3 done in 0.036135 seconds.
Best bit: 0 rank: 0.        0.700786    0x2c       421
[INFO] Attack of byte number 4 done in 0.037413 seconds.
Best bit: 0 rank: 0.        0.522245    0x31       418
[INFO] Attack of byte number 5 done in 0.049754 seconds.
Best bit: 0 rank: 0.        0.500103    0x20       451
[INFO] Attack of byte number 6 done in 0.032009 seconds.
Best bit: 0 rank: 7.       -0.394506    0xf        427
Best bit: 1 rank: 0.       -0.655525    0xf        591
[INFO] Attack of byte number 7 done in 0.040835 seconds.
Best bit: 2 rank: 0.       -0.470212    0x7        598
[INFO] Total attack of file LUT/DES_SBOX done in 0.335672 seconds.
```

And this one worked, which is the attack we discussed in our paper.

Right now Daredevil doesn't attack yet all key bytes at once automatically so you've to break them one by one. But things will evolve, so expect the instructions and features of the tools to change soon, stay tuned!
