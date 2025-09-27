
#include <cstring>
#include "DuXp-p.h"

uint64_t DuX_F_p::Model_p(uint64_t state)
{
  if(state < 0)
  {
    return (modulus-(modulus-state)%modulus) % modulus;
  }
  else
  {
    return state%modulus;
  }
}

// This function adds the round key to state.
// The round key is added to the state by an XOR function.
void DuX_F_p::addRoundKey(uint64_t state[], uint64_t RoundKey[], int round)
{
  int i;
  for(i=0;i<BlockWords;i++)
    {
      int key_id = BlockWords*round+i;
	    state[i] = (state[i] + RoundKey[key_id]) % modulus;
    }
}

void DuX_F_p::subtractRoundKey(uint64_t state[], uint64_t RoundKey[], int round)
{
  int i;
  for(i=0;i<BlockWords;i++)
    {
      int key_id = BlockWords*round+i;
	    state[i] = (state[i]+ (modulus- RoundKey[key_id])) % modulus;
    }
}


void DuX_F_p::decSboxFi(uint64_t state[], int begin)
{
  uint64_t c0=state[begin];
  uint64_t c1=state[begin+1];
  uint64_t c2=state[begin+2];
  uint64_t c3=state[begin+3];

  uint64_t temp = (c1*c0+c3+roundConstant) % modulus;

  state[begin] = c1;
  state[begin+1] = c2;
  state[begin+2] = temp;
  state[begin+3] = c0;
}

void DuX_F_p::decLinearLayer(uint64_t in[16],int t)
{
    int j;  
    uint64_t temp[16];
    for(j=0;j<16;j++){
      temp[j] = in[j];
    } 
	int roundnum = ((t&0x2)>>1)&1 ^ t&0x1;
    // invert linear Layer
    if(roundnum%2==0) {
    for(j=0; j<16; j++){
      in[j] =    (temp[(j+1)%16]
                ^ temp[(j+4)%16]
                ^ temp[(j+8)%16]
                ^ temp[(j+9)%16]
                ^ temp[(j+13)%16]) % modulus;
      }
    }
    else{
      for(j=0; j<16; j++){
      in[j] =    (temp[(j+1)%16]
                ^ temp[(j+5)%16]
                ^ temp[(j+8)%16]
                ^ temp[(j+12)%16]
                ^ temp[(j+13)%16]) % modulus;
      }
    }
}

// Cipher is the main function that encrypts the PlainText.
void DuX_F_p::decryption(uint64_t out[], uint64_t in[], uint64_t RoundKey[])
{
  int i, r;
  // initial key addition
  // Add Round key before first round

  for(i=0; i<BlockWords; i++){
      out[i] = in[i];
  }

  subtractRoundKey(out, RoundKey, 0);

  // There will be Nr rounds.
  // The first Nr-1 rounds are identical.
  // These Nr-1 rounds are executed in the loop below.
  for(r=1; r<ROUND; r++){


    // S Layer -- 4 sbox
    for(i=0; i<4; i++){
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
      decSboxFi(out, i*4);
    }

    // linear Layer
    decLinearLayer(out, RoundKey[r*16+15]);
    subtractRoundKey(out, RoundKey, r);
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
    subtractRoundKey(out, RoundKey, ROUND);
  }

}

void DuX_F_p::encSboxFi(uint64_t state[], int begin)
{
  uint64_t c0=state[begin];
  uint64_t c1=state[begin+1];
  uint64_t c2=state[begin+2];
  uint64_t c3=state[begin+3];

  uint64_t temp = (modulus -(c0*c3+roundConstant+(modulus -(c2)%modulus))% modulus) % modulus;

  state[begin] = c3;
  state[begin+1] = c0;
  state[begin+2] = c1;
  state[begin+3] = temp;
}

void DuX_F_p::encLinearLayer(uint64_t in[16],int t)
{
    uint64_t temp[16];
    int j;
    
    for(j=0;j<16;j++){
      temp[j] = in[j];
      
    }  
	int roundnum = ((t&0x2)>>1)&1 ^ t&0x1;
    // linear Layer
    if(roundnum%2==0){
    for(j=0; j<16; j++){
      in[j] =   (temp[(j+0)%16] * 23249 % modulus	+ temp[(j+1)%16] * 3677 % modulus	+  temp[(j+2)%16] * 25325 % modulus	+ temp[(j+3)%16] * 6346 % modulus +
				temp[(j+4)%16] * 19394 % modulus	+ temp[(j+5)%16] * 26808 % modulus	+  temp[(j+6)%16] * 17615 % modulus	+ temp[(j+7)%16] * 52608 % modulus +
				temp[(j+8)%16] * 3974 % modulus	+ temp[(j+9)%16] * 53794 % modulus	+  temp[(j+10)%16] * 52311 % modulus	+ temp[(j+11)%16] * 41042 % modulus +
				temp[(j+12)%16] * 7829 % modulus	+ temp[(j+13)%16] * 30663 % modulus+ temp[(j+14)%16] * 60021 % modulus	+ temp[(j+15)%16] * 60318 % modulus 
                ) % modulus;                 
      }
    }
    else{
      for(j=0; j<16; j++){
      in[j] =   ( 
                (temp[(j+0)%16] * 19394 % modulus	+ temp[(j+1)%16] * 26808 % modulus	+  temp[(j+2)%16] * 17615 % modulus	+ temp[(j+3)%16] * 52608 % modulus +
				temp[(j+4)%16] * 3974 % modulus	+ temp[(j+5)%16] * 53794 % modulus	+  temp[(j+6)%16] * 52311 % modulus	+ temp[(j+7)%16] * 41042 % modulus +
				temp[(j+8)%16] * 7829 % modulus	+ temp[(j+9)%16] * 30663 % modulus	+  temp[(j+10)%16] * 60021 % modulus	+ temp[(j+11)%16] * 60318 % modulus +
				temp[(j+12)%16] * 23249 % modulus	+ temp[(j+13)%16] * 3677 % modulus	+  temp[(j+14)%16] * 25325 % modulus	+ temp[(j+15)%16] * 6346 % modulus 
                ) % modulus;                 
      }
    }
}


// Cipher is the main function that encrypts the PlainText.
void DuX_F_p::encryption(uint64_t out[], uint64_t in[], uint64_t RoundKey[])
{
  int i, r;
  // initial key addition
  // Add Round key before first round

  for(i=0; i<16; i++){
      out[i] = in[i];
  }
  addRoundKey(out, RoundKey, 0);

  // There will be Nr rounds.
  // The first Nr-1 rounds are identical.
  // These Nr-1 rounds are executed in the loop below.
  for(r=1;r<ROUND;r++){
    // S Layer -- 4 sbox
    for(i=0; i<4; i++){
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
      encSboxFi(out, i*4);
    }
    // linear Layer
    encLinearLayer(out,RoundKey[r*16+15]);
    addRoundKey(out, RoundKey, r);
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
    addRoundKey(out, RoundKey, ROUND);
  }
}

// This function produces Nb(Nr+1) round keys.
// The round keys are used in each round to encrypt the states.
void DuX_F_p::constantForKey(uint64_t RC[56][4])
{
    // Nr is the round number
    // Nk is the number of 64-bit Feistel works in the key 4bytes each round.
    
    // The first round key is the key itself. [0-4]
    int i,j,k;
    for(i=0;i<56;i++)
    {
      uint64_t tmp[4];
      for(j=0; j<4; j++)
      {
        tmp[j] = 4*i+j+1;
        // printf("%04x ",tmp[j]);

      }
      
      //Sf(tmp)
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);
      encSboxFi(tmp, 0);

      // mcsry RC[i]=tmp;
      // memcpy(&RC[i], &tmp[0], 4);
      for(j=0; j<4; j++) {
        // printf("%04x ",tmp[j]);
        RC[i][j] = tmp[j];
      }
      // cout<< endl;
      // RC[i] = &tmp;
    }
}

// array a, length = l, <<<3
void DuX_F_p::rotation(uint64_t *a, int l,int r)
{
	uint64_t temp[l];
	for (int i = 0; i < l; i++){
		temp[i] = a[(i+r)%l];
	}
  for (int i =0; i< l; i++)
  {
    a[i]=temp[i];
  }
}

// This function produces Nb(Nr+1) round keys.
// The round keys are used in each round to encrypt the states.
long DuX_F_p::KeyExpansion(uint64_t RoundKey[], uint64_t Key[])
{
    // Nr is the round number
    // Nk is the number of 64-bit Feistel works in the key 4bytes each round.
    int Nr = ROUND;
    int Nk = BlockWords; // 128/8= 16
    
    // The first round key is the key itself. [0-4]
     int i,j,k;
    uint64_t RoundKeytemp[16];
    for(i=0;i<Nk;i++)
    {
        RoundKey[i]=Key[i];
        RoundKeytemp[i]= Key[i];
    }

    uint64_t RC[56][4];
    constantForKey(RC);

    int x4id = 16;

    for(i=0;i<Nr;i++)
    {
      for(k=0;k<4;k++){
          uint64_t sx0[4];
          uint64_t sx1[4];
    
          uint64_t y0[4],y1[4],y2[4],y3[4];
          for(j=0;j<4;j++) 
          {
            sx0[j]= RoundKeytemp[0+j];
            sx1[j]= RoundKeytemp[4+j];
          }
          encSboxFi(sx0, 0);
          encSboxFi(sx0, 0);
          encSboxFi(sx0, 0);
          encSboxFi(sx0, 0);
          encSboxFi(sx1, 0);
          encSboxFi(sx1, 0);
          encSboxFi(sx1, 0);
          encSboxFi(sx1, 0);
          for(j=0;j<4;j++) 
          {
            y0[j]= (sx0[j] + RoundKeytemp[8+j] + RC[i][j]) % modulus;
            y1[j]= (sx1[j] + RoundKeytemp[0+j] + RoundKeytemp[12+j] + RC[i][j]) % modulus;
            y2[j]= (sx1[j] + RoundKeytemp[12+j]) % modulus;
            y3[j]= (RoundKeytemp[4+j]) % modulus;
          }
       for(j=0; j<4; j++)
          {
            RoundKeytemp[j]=y0[j];
            RoundKeytemp[j+4]=y1[j];
            RoundKeytemp[j+8]=y2[j];
            RoundKeytemp[j+12]=y3[j];
            
          }
      }
      for(j=0;j<4;j++){
        RoundKey[x4id+j] = RoundKeytemp[j];
        RoundKey[x4id+j+4] = RoundKeytemp[j+4];
        RoundKey[x4id+j+8] = RoundKeytemp[j+8];
        RoundKey[x4id+j+12] = RoundKeytemp[j+12];
      }
        
        x4id +=16;
    }

  return Nr+1;
}

//  Change to Decrypt roundkey
//  1. roundkey in reversed order
//  2. Except the first and the last roundkey, 
//     others are the roundkey with inverse transformation of the linear function.
void DuX_F_p::decRoundKey(uint64_t RoundKey_invert[], uint64_t RoundKey[])
{
    int Nr = ROUND;
    int Nk = BlockWords; // 128/8= 16
    if (1>Nr) return; // no data/key
    int i;
    // the first and last Decrypt round key donot need linear exchange
    long Begin = 0;
    long invertBegin = Nk*(Nr);
    for(int j = 0; j<Nk; j++) {
      RoundKey_invert[invertBegin+j]=RoundKey[Begin+j];
    }

    // dec round key = L^-1(key)
    for(i = 1; i<Nr; i++)
    {
        Begin = Nk*i;
        invertBegin = Nk*(Nr-i);
        uint64_t tempKey[Nk];
        // memcpy(&tempKey[0], &RoundKey[Begin], Nk);
            for(int j = 0; j<Nk; j++) {
              tempKey[j]= RoundKey[Begin+j];
            }
        decLinearLayer(tempKey, tempKey[15]);
        // memcpy(&RoundKey_invert[invertBegin], &tempKey[0], Nk);
        for(int j = 0; j<Nk; j++) {
          RoundKey_invert[invertBegin+j]= tempKey[j];
        }
    }


    // the first and last Decrypt round key donot need linear exchange
    Begin = Nk*(Nr);
    invertBegin = 0;
    for(int j = 0; j<Nk; j++) {
      RoundKey_invert[invertBegin+j]= RoundKey[Begin+j];
    }

}
