#include "DuX2-16.h"

long Nks_ = 16;


// The round key is added to the state by an XOR function.
void addRoundKey(Vec<GF2E>& state, Vec<GF2E>& RoundKey, int round)
{
  int i, blockByte = Nks_;
  for(i=0;i<(blockByte);i++)
    {
      int key_id = blockByte*round+i;
	    state[i] += RoundKey[key_id];
    }
}

void encSboxFi(Vec<GF2E>& state, int begin)
{
  GF2E c0=state[begin];
  GF2E c1=state[begin+1];
  GF2E c2=state[begin+2];
  GF2E c3=state[begin+3];

  GF2E roundConstant = conv<GF2E>(GF2XFromBytes(&roundConstant_char, 1));
  GF2E temp = c0 * c3 + c2 + roundConstant;

  state[begin] = c3;
  state[begin+1] = c0;
  state[begin+2] = c1;
  state[begin+3] = temp;
}
void encLinearLayer(Vec<GF2E>& in,int t)
{
    Vec<GF2E> temp;
    temp.SetLength(Nks_);
    int j;
    GF2E in_all= GF2E::zero();
    for(j=0;j<Nks_;j++){
      temp[j] = in[j];
      in_all += in[j];
    }  
	int roundnum = ((t&0x2)>>1)&1 ^ t&0x1;
    // linear Layer
    if(roundnum%2==0)
    {
    for(j=0; j<Nks_; j++){
      in[j] =   in_all 
                + temp[(j+2)%Nks_]
                + temp[(j+5)%Nks_]
                + temp[(j+6)%Nks_]
                + temp[(j+11)%Nks_]
                + temp[(j+13)%Nks_];                 
      }
    }
    else{
      for(j=0; j<Nks_; j++){
      in[j] =   in_all 
                + temp[(j+1)%Nks_]
                + temp[(j+2)%Nks_]
                + temp[(j+7)%Nks_]
                + temp[(j+9)%Nks_]
                + temp[(j+14)%Nks_];                 
       }
    }
}


// Cipher is the main function that encrypts the PlainText.
void DuX2_16_encryption(unsigned char outCh[], unsigned char inCh[], Vec<GF2E>& RoundKey, int Nr)
{
  int i,round;
  // initial key addition
  // Add Round key before first round
  Vec<GF2E> in, out;
  in.SetLength(Nks_);
  out.SetLength(Nks_);
  for(i=0;i<Nks_;i++)
  {
    unsigned char tmp[2]={inCh[2*i], inCh[2*i+1]};
    in[i] = conv<GF2E>(GF2XFromBytes(tmp, 2));
  }

  for(i=0; i<Nks_; i++){
      out[i] = in[i];
  }
  addRoundKey(out, RoundKey, 0);

  // There will be Nr rounds.
  // The first Nr-1 rounds are identical.
  // These Nr-1 rounds are executed in the loop below.
  for(round=1;round<Nr;round++){
    // S Layer -- 4 sbox
    for(i=0; i<4; i++){
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
    }
    // linear Layer
    encLinearLayer(out,RoundKey[round*16+15]);
    addRoundKey(out, RoundKey, round);
  }

  // The last round is given below.
  // Linear layer is not here in the last round
  {
    for(i=0; i<4; i++){
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
    }
    addRoundKey(out, RoundKey, Nr);
  }

  for(i=0; i<Nks_; i++)
  {
    unsigned char p[2];
    BytesFromGF2X(p, conv<GF2X>(out[i]), 2);
    outCh[2*i] = p[0];
    outCh[2*i+1] = p[1];
  }
}
void decLinearLayer(Vec<GF2E>& in,int t)
{
    int j;  
    Vec<GF2E> temp;
    temp.SetLength(Nks_);
    for(j=0;j<Nks_;j++){
      temp[j] = in[j];
    }  
	int roundnum = ((t&0x2)>>1)&1 ^ t&0x1; 
    // invert linear Layer
     if(roundnum%2==0) {
     for(j=0; j<16; j++){
      in[j] =    temp[(j+1)%Nks_]
                ^ temp[(j+4)%Nks_]
                ^ temp[(j+8)%Nks_]
                ^ temp[(j+9)%Nks_]
                ^ temp[(j+13)%Nks_];
      }
    }
    else{
      for(j=0; j<16; j++){
      in[j] =    temp[(j+1)%Nks_]
                ^ temp[(j+5)%Nks_]
                ^ temp[(j+8)%Nks_]
                ^ temp[(j+12)%Nks_]
                ^ temp[(j+13)%Nks_];
      }
     }
}


void decSboxFi(Vec<GF2E>& state, int begin)
{
  GF2E c0=state[begin];
  GF2E c1=state[begin+1];
  GF2E c2=state[begin+2];
  GF2E c3=state[begin+3];

  GF2E roundConstant = conv<GF2E>(GF2XFromBytes(&roundConstant_char, 1));
  GF2E temp = c1 * c0 + c3 + roundConstant;

  state[begin] = c1;
  state[begin+1] = c2;
  state[begin+2] = temp;
  state[begin+3] = c0;
}

// Cipher is the main function that encrypts the PlainText.
void DuX2_16_decryption(unsigned char outCh[], unsigned char inCh[], Vec<GF2E>& RoundKey, int Nr)
{
  int i,round;
  // initial key addition
  // Add Round key before first round

  Vec<GF2E> in, out;
  in.SetLength(Nks_);
  out.SetLength(Nks_);

  for(i=0;i<Nks_;i++)
  {
    unsigned char tmp[2]={inCh[2*i], inCh[2*i+1]};
    in[i] = conv<GF2E>(GF2XFromBytes(tmp, 2));
  }

  for(i=0; i<Nks_; i++){
      out[i] = in[i];
  }

  addRoundKey(out, RoundKey, 0);

  // There will be Nr rounds.
  // The first Nr-1 rounds are identical.
  // These Nr-1 rounds are executed in the loop below.
  for(round=1;round<Nr;round++){
    // S Layer -- 4 sbox
    for(i=0; i<4; i++){
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
    }

    // linear Layer
    decLinearLayer(out, RoundKey[round*16+15]);
    addRoundKey(out, RoundKey, round);
  }

  // The last round is given below.
  // Linear layer is not here in the last round
  {
    for(i=0; i<4; i++){
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
    }
    addRoundKey(out, RoundKey, Nr);
  }

  for(i=0; i<Nks_; i++)
  {
    unsigned char p[2];
    BytesFromGF2X(p, conv<GF2X>(out[i]), 2);
    outCh[2*i] = p[0];
    outCh[2*i+1] = p[1];
  }
}

// This function produces Nb(Nr+1) round keys.
// The round keys are used in each round to encrypt the states.
void constantForKey(Vec<GF2E>& RCi, long round, int i)
{
    // Nr is the round number
    // Nk is the number of 64-bit Feistel works in the key 4bytes each round.
    // int Nr = round;
    RCi.SetLength(4);
    // *(GF2E *)(RC + i*4 + j)
    // The first round key is the key itself. [0-4]
    int j;

      Vec<GF2E> tmp;
      tmp.SetLength(4);
      for(j=0; j<4; j++)
      {
        unsigned char t = 4*i+j+1;
        // printf("%02x ", t);
        tmp[j] = conv<GF2E>(GF2XFromBytes(&t, 1));
      }
      // printf("!\n");
      
      //Sf(tmp)
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);

      // mcsry RC[i]=tmp;
      RCi = tmp;
      // unsigned char p;
      // for(j=0; j<4; j++)
      // {
      //   BytesFromGF2X(&p, conv<GF2X>(RCi[j]), 1);
      //   printf("%02x ",p);
      // }
      // printf("\n");
}


// array a, length = l, <<<3
void rotation(Vec<GF2E>& a, int l, int r){
	Vec<GF2E> temp;
  temp.SetLength(l);
	for (int i = 0; i < l; i++){
		temp[i] = a[(i+r)%l];
	}
  for (int i =0; i< l; i++)
  {
    a[i]=temp[i];
  }
}
long DuX2_16_KeyExpansion(unsigned char RoundKey[], long round, long blockByte,  unsigned char Key[])
{
    // Nr is the round number
    // Nk is the number of 64-bit Feistel works in the key 4bytes each round.
    int Nr = round;
    int Nk = blockByte; // 128/8= 16
    
    // The first round key is the key itself. [0-4]
    int i,j,k;
    for(i=0;i<Nk;i++)
    {
        RoundKey[i]=Key[i];
    }

    // the rest round key is the key it self.
    for(i=1; i<=Nr; i++) //[1-9]
    { 
      for(j=0;j<Nk;j++) //[0-16]
      {
          k = Nk * i;  // k = 8*r
          RoundKey[k+j]=Key[j]| Key[(j+i)%Nk];
      }
    }
  return Nr+1;
}

//  Change to Decrypt roundkey
//  1. roundkey in reversed order
//  2. Except the first and the last roundkey, 
//     others are the roundkey with inverse transformation of the linear function.
void DuX2_16_decRoundKey(Vec<GF2E>& RoundKey_invert, Vec<GF2E>& RoundKey, long Nr, long blockByte)
{
    int Nk = blockByte; // 128/8= 16
    if (1>Nr) return; // no data/key
    int i;
    // the first and last Decrypt round key donot need linear exchange
    long Begin = 0;
    long invertBegin = Nk*(Nr);
    // memcpy(&RoundKey_invert[invertBegin], &RoundKey[Begin], Nk);
    for(i=0; i<Nk; i++)
    {
      RoundKey_invert[Nk*(Nr)+i] = RoundKey[i];
    }

    // dec round key = L^-1(key)
    for(i = 1; i<Nr; i++)
    {
        Begin = Nk*i;
        invertBegin = Nk*(Nr-i);
        Vec<GF2E> tempKey;
        tempKey.SetLength(Nk);
        for(int j=0; j<Nk; j++)
        {
          tempKey[j] = RoundKey[Begin+j];
        }
        decLinearLayer(tempKey, tempKey[15]);
        for(int j=0; j<Nk; j++)
        {
          RoundKey_invert[invertBegin+j] = tempKey[j];
        }
    }
    // the first and last Decrypt round key donot need linear exchange
    Begin = Nk*(Nr);
    invertBegin = 0;
    for(int j=0; j<Nk; j++)
    {
      RoundKey_invert[invertBegin+j] = RoundKey[Begin+j];
    }

}



