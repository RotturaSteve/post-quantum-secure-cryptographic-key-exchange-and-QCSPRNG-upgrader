The Rottura Algorithms, #1, post-quantum secure cryptographic key exchange algorithm


_______________the alg_____ Summary, it looks like this at its core, but requires special handling inside this to secure against timer etc:

  WE:O=rand512();W=rand512(); // initial try for modulus, CHANGES ; NOTICE: W,O can be generated within the "ME:" party's round and transmitted there alternatively, fyi...     
  do
  {
      ME:    // note -- party 1 has its own random seed    // note 2 -- each party CAN do these dynamic claused loops and it DOES work ;; 
          do {M=rand896();I=rand16();mW=(W*M)%O;OMW=mW;nmW=mW;oI=I;while (I&&(I--||!mW)){nmW-=rand640();if (!(rand()%2))mW*=nmW;else mW-=nmW;mW%=O;}factOMW=mW;}while(!factOMW); mW+=rand640();mM=(M*mW)%O; I=oI;OMM = mM; // publish mM
      YOU:   // note -- party 2 has its own random seed
          do {Y=rand896();U=rand16();yW=(W*Y)%O;OYW=yW;nyW=yW;oU=U;while (U&&(U--||!yW)){nyW-=rand640();if (!(rand()%2))yW*=nyW;else yW-=nyW;yW%=O;}factOYW=yW;}while (!factOYW); yW+=rand640();yY=(Y*yW)%O; U=oU;OYY = yY; // publish yY        
     ME_2:yY*=M;yY%=O;yY*=mW;yY%=O;mS = yY;   
    YOU_2:mM*=Y;mM%=O;mM*=yW;mM%=O;yS = mM;   
WE_2 :if (mS != yS) printf("ERROR\n");else printf("Shared key established, at Y,U\n"); // just to test    
  }while (mS == yS); // NOTICE: this loop is just to prove the generated keys do match// (inequality nor zero case(s) doesn't happen with the subtractions in the loops as of '25) in telemetry each party would demand a new round or combine rounds until mS > 0 , yS > 0 per party respectively ;; 

_______________the alg, with required safeguards as notes_____ 


  // the loop below is just a test loop containing section headers named for two parties each; Each party has their own random-seed and variables on isolated devices
  // all randoms are ChaCha20,ISAAC OR/AND self-referentially using these factorial-like loops themselves to upgrade entropy of inferior RNGs per my other algs;
  // obviously rand896() means an 896-bit QCSPRNG random... Again, you can upgrade PRNGs to QCSPRNG using loops like herein, see my other algorithm...
  // the only transmitted items are public scoped W, O, and private yet transmitted mM, yY... agreeding double-blind as mS, yS
  // time influence avoidance in random-seeds can be better than this hot mess of {     //    sha512(((clock_gettime(CLOCK_BOOTTIME, &ts).tv_sec * 1000000000LL 
  // + clock_gettime(CLOCK_BOOTTIME, &ts).tv_nsec)) 
  //      ^ ( (ts.tv_sec & 0xFF) ^ (ts.tv_nsec & 0xFF) ) + 2.0*sqrt(-2.0*log((double)rand()/RAND_MAX))*cos(2.0*_MPIl*(double)rand()/RAND_MAX))) }
  //        + private pregenerated outside of overall runtime PRNG table[Nth seed mask generated] (mask with a table itself seeded entirely outside predictability)
  ME: generate 1M regular PRNG table
  YOU: generate 1M regular PRNG table
  WE:O=rand512(); // initial try for modulus, CHANGES ; NOTICE: W,O can be generated within the "ME:" party's round and transmitted there alternatively, fyi...
     W=rand512(); //transmit W;
  do
  {
     ME:    // note -- party 1 has its own random seed    // note 2 -- each party CAN do these dynamic claused loops and it DOES work ;; 
        make_my_own_random_seed(); // can't let timer influence output use Gaussian Noise, core temperatures, etc.
       do {M=rand896();I=rand16();mW=(W*M)%O;OMW=mW;nmW=mW;oI=I;while (I&&(I--||!mW)){nmW-=rand640();if (!(rand()%2))mW*=nmW;else mW-=nmW;mW%=O;}factOMW=mW;}while(!factOMW); mW+=rand640();mM=(M*mW)%O; I=oI;OMM = mM; // publish mM
//NOTE: I,U rand16 can be upgraded to rand24() or more if you're on a fast computer       
       Optional::Wait(MaxTimeEverTakenGeneratingTheAbove); Optional::Wait(CovertTimingChannelEliminationTimeDuration);
       // NOTE: on really fast computers you'd be actually doing all this INSIDE the covert-timing channel instead of mitigating the existence of one
    // NOTE: party 2 has its own random seed // NOTICE: products are stored in twice bitwidths of variables AS AN OPTION to ensure whatever that might ensure so mW*=X stores into TWICE mW's bitwith BEFORE taking to modulus!!!! <---- IMPORTANT
    YOU:
        Optional::Recommended::TimerWaitBecauseOtherwiseWouldKnowTimerInfluencedRandomSeed();
        make_your_own_random_seed();        
        do {Y=rand896();U=rand16();yW=(W*Y)%O;OYW=yW;nyW=yW;oU=U;while (U&&(U--||!yW)){nyW-=rand640();if (!(rand()%2))yW*=nyW;else yW-=nyW;yW%=O;}factOYW=yW;}while (!factOYW); yW+=rand640();yY=(Y*yW)%O; U=oU;OYY = yY; // publish yY        
       Optional::Wait(MaxTimeEverTakenGeneratingTheAbove); Optional::Wait(CovertTimingChannelEliminationTimeDuration);
    ME_2 :yY*=M;yY%=O;yY*=mW;yY%=O;mS = yY;   
    YOU_2:mM*=Y;mM%=O;mM*=yW;mM%=O;yS = mM;   
WE_2 :if (mS != yS) printf("ERROR\n");else printf("Shared key established to origin_document, at Y,U\n"); // just to test
WE_3:      
    // NOTICE: this loop is just to prove the generated keys do match
  }while (mS == yS); // (inequality nor zero case(s) doesn't happen with the subtractions in the loops as of '25) in telemetry each party would demand a new round or combine rounds until mS > 0 , yS > 0 per party respectively ;; 
    
  // NOTE, repeating that timer influence on random seed can be dodged in something nicer than: 
  //sha(fmod( ( ((clock_gettime(CLOCK_BOOTTIME, &ts).tv_sec * 1000000000LL 
  //+ clock_gettime(CLOCK_BOOTTIME, &ts).tv_nsec)) ^ ( (ts.tv_sec & 0xFF) ^ (ts.tv_nsec & 0xFF) ) )
  //+ (2.0@~standarddeviation*sqrt(-2.0*log((double)rand()/RAND_MAX))*cos(2.0*_MPIl*(double)rand()/RAND_MAX)), modulusforbitwidth)) + PRNGtable[Nthkey++];
  // (mask with a table itself seeded entirely outside predictability, meaning before each party's runtime entirely and unpredictably so)
)
_______________the alg, should be able to sign things and act act blockchain later, still exploring it_____     
    
draft of signing idea:
signing, albeit daisy-chained (requiring the verifier to traverse the signings backwards fully for full verification) is quantum-secure also;
the signer withholds the first instance origin Y,U values but does provide the mS shared-key those Y,U values would have established from published OMM (first round mM)...
then on the next signing pipes that Y,U with W into the Y',U' values and discloses Y,U directly... Thus the verifier sees that only Y,U provided
could have possibly signed THE PRIOR signing on that OMM=first mM and only for the origin document used to initiate the signer as distinct in the first "origin sign";
And so on, so that upon any new signing the signature OMM'=initial mM' for that new signing's process the new Y',U',W' already fused to W are fused to the old Y,U,W
(being piped down the new Y',U',W' inputs) and only the initial origin signer could have done this.



---- as entropy/random upgrader from PRNG to QCSPRNG

The Rottura Algorithms, #2, quantum-secure psuedo-random number generator
(generate entropy to bitwidth until it's QCSPRNG using same methodology and same loop as the secure-handshake alg.)

near maximal entropy becomes QCSPRNG from inferior pseudo-random-number-generators

this will work but you have to preface it with some ops, 
you get gausian entropy avalanching a modulus off the nanoseconds timer modulus by a modulus you know will roll over in short times,
so it gives nothing away but is unique per runtime, and mix that with seeds to lesser random functions, and THEN run it through this loop,
so NO you are NOT just using rand(),srand() because that's just too alarmingly annoying and inferior so use like ISAAC random indexes into an ISAAC array, as seeding and RNG.
Then you feed THAT into this, and this will promote it to QCSPRNG... IF you do that part properly, and, bear with me, accept this is me wanting to just note this for you really quick, although THIS WILL WORK fed right.

instead of rand() and srand() you're using gaussian noised input to sha512, despite atrocious snippit, like: sha512(((clock_gettime(CLOCK_BOOTTIME, &ts).tv_sec * 1000000000LL + clock_gettime(CLOCK_BOOTTIME, &ts).tv_nsec)) ^ ( (ts.tv_sec & 0xFF) ^ (ts.tv_nsec & 0xFF) ) + 2.0*sqrt(-2.0*log((double)rand()/RAND_MAX))*cos(2.0*_MPIl*(double)rand()/RAND_MAX))) ;
...To stop enemy presumptions about timer times ruining whatever else we do... and we can augment with atrocious but effective mixing with rdtsc (for between threading speed timing)



ME: // The point would be to upgrade the lamest things like [ 
    //    sha512(((clock_gettime(CLOCK_BOOTTIME, &ts).tv_sec * 1000000000LL + clock_gettime(CLOCK_BOOTTIME, &ts).tv_nsec)) 
    //      ^ ( (ts.tv_sec & 0xFF) ^ (ts.tv_nsec & 0xFF) ) + 2.0*sqrt(-2.0*log((double)rand()/RAND_MAX))*cos(2.0*_MPIl*(double)rand()/RAND_MAX)))
    // ] into QCSPRNG // we know this is not random seed security through obfuscation whatsoever, but we're still doing it... 
    // ...but you have to do a modulus on the clock which repeats a lot and do so under a minimum realtime number of cycles before proceeding;
    // ...you use guassian noise and/or pre-existing digitial signatures to make sure the seek to this algorithm is itself appropriate;


............... etc............ etc..............








